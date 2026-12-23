// Package xdrcompat is the only place ingestion touches Stellar XDR. It pins
// the XDR library (go.mod), refuses ledgers from protocols it was not checked
// against, and turns LedgerCloseMeta into the few facts the Phase 1 detectors
// need. Anything it does not recognize is an error, never a skip or a guess
// (ARCHITECTURE §12 step 5).
package xdrcompat

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/stellar/go-stellar-sdk/amount"
	"github.com/stellar/go-stellar-sdk/strkey"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/entity"
)

// MaxProtocol is the highest ledger protocol version this build accepts.
// The pinned go-stellar-sdk v0.7.3 carries Protocol 28 XDR; on 2026-10-28 it
// decoded 50 live testnet Protocol 29 ledgers and re-encoded them byte for
// byte. Protocol 30 needs v0.8.0+ and the ARCHITECTURE §12 runbook.
const MaxProtocol = 30

// ErrUnknownXDR means the ledger could not be decoded completely and exactly
// by the pinned XDR definitions. Ingestion must halt.
var ErrUnknownXDR = errors.New("xdrcompat: unknown or malformed XDR")

// ErrUnsupportedProtocol means the ledger is from a protocol newer than
// MaxProtocol. Ingestion must halt until the XDR library is upgraded.
var ErrUnsupportedProtocol = errors.New("xdrcompat: unsupported protocol version")

// ErrInvalidData means the XDR decoded but a value breaks a ledger rule this
// package relies on (for example a non-alphanumeric asset code). Halt.
var ErrInvalidData = errors.New("xdrcompat: invalid ledger data")

// Ledger is a decoded ledger's identity plus the extracted facts.
type Ledger struct {
	Sequence     uint32
	Hash         [32]byte
	PreviousHash [32]byte
	Protocol     uint32
	CloseTime    int64 // unix seconds, from the ledger header
	Facts        Facts
}

// Facts are the Phase 1 detector inputs found in one ledger.
type Facts struct {
	// Assets lists each distinct credit asset that gained a trustline in this
	// ledger, in first-seen order. Trustline creation is when a code/issuer
	// pair first becomes holdable, which is what the look-alike detector needs.
	Assets []Asset
	// HomeDomains lists accounts whose home_domain was set or changed, with
	// the final value in this ledger (empty means cleared).
	HomeDomains []HomeDomain
	// Approvals lists SEP-41 `approve` events in the order the ledger emitted
	// them. The last event for one (owner, token, spender) wins; the projection
	// keeps amount 0 so a revocation's history is not lost.
	Approvals []Approval
}

// Approval is one SEP-41 approve event (SEP-0041 §Events, verified against the
// spec text on 2026-12-03): topics ["approve", from: Address, spender: Address]
// and data either a Vec [amount: i128, live_until_ledger: u32] or a Map with
// amount/live_until_ledger keys. Owner and Spender are normalized G... accounts
// (a muxed M... address is reduced to its G... account); approvals whose owner
// or spender is a contract address are not account allowances and are skipped.
type Approval struct {
	Token            string // C... contract strkey that emitted the event
	Owner            string // G... account strkey
	Spender          string // G... account strkey
	Amount           string // exact i128 base units as a decimal string
	ExpirationLedger uint32 // 0 means no expiration in SEP-41
}

// Asset is a classic credit asset. Code is ASCII alphanumeric, 1-12 chars.
type Asset struct {
	Code   string
	Issuer string // G... strkey
}

// HomeDomain is an account's home_domain as written to the ledger. The value
// is untrusted: consumers must normalize and escape it before any use.
type HomeDomain struct {
	Account string // G... strkey
	Domain  string
}

// Decode parses one base64-decoded LedgerCloseMeta, requires every byte to be
// consumed and the re-encoding to match exactly, checks the protocol version
// and extracts facts.
func Decode(raw []byte) (Ledger, error) {
	meta, l, err := decodeMeta(raw)
	if err != nil {
		return Ledger{}, err
	}
	x := newExtractor()
	if err := x.ledger(meta); err != nil {
		return Ledger{}, fmt.Errorf("ledger %d: %w", l.Sequence, err)
	}
	l.Facts = x.facts()
	return l, nil
}

// decodeMeta applies the checks every caller of this package must pass before
// trusting a decoded ledger: exact re-encoding (nothing dropped or normalized
// away) and the protocol gate. It returns the meta and the ledger's identity.
func decodeMeta(raw []byte) (xdr.LedgerCloseMeta, Ledger, error) {
	var meta xdr.LedgerCloseMeta
	if err := xdr.SafeUnmarshal(raw, &meta); err != nil {
		return meta, Ledger{}, fmt.Errorf("%w: %v", ErrUnknownXDR, err)
	}
	// A clean round trip shows nothing was dropped or normalized away.
	again, err := meta.MarshalBinary()
	if err != nil || !bytes.Equal(again, raw) {
		return meta, Ledger{}, fmt.Errorf("%w: re-encoding differs", ErrUnknownXDR)
	}
	hdr, err := header(meta)
	if err != nil {
		return meta, Ledger{}, err
	}
	l := Ledger{
		Sequence:     uint32(hdr.Header.LedgerSeq),
		Hash:         hdr.Hash,
		PreviousHash: hdr.Header.PreviousLedgerHash,
		Protocol:     uint32(hdr.Header.LedgerVersion),
		CloseTime:    int64(hdr.Header.ScpValue.CloseTime),
	}
	if l.Protocol > MaxProtocol {
		return meta, Ledger{}, fmt.Errorf("%w: ledger %d is protocol %d, max %d", ErrUnsupportedProtocol, l.Sequence, l.Protocol, MaxProtocol)
	}
	return meta, l, nil
}

// Module is one deployed contract's WASM as it was written to the ledger.
type Module struct {
	Hash   [32]byte // sha256 of Code, which is also the ContractCode ledger key
	Code   []byte
	Ledger uint32 // sequence of the ledger that wrote it
}

// Modules decodes one LedgerCloseMeta with the same strictness as Decode and
// returns every contract WASM written to that ledger, deduplicated by hash and
// in first-seen order. It exists for the fuzz-seed exporter (cmd/intel-fuzz-seeds):
// the modules are public ledger data used as parser inputs, and nothing here
// analyzes them.
func Modules(raw []byte) ([]Module, error) {
	meta, l, err := decodeMeta(raw)
	if err != nil {
		return nil, err
	}
	lists, err := changeLists(meta)
	if err != nil {
		return nil, err
	}
	var out []Module
	seen := map[[32]byte]bool{}
	for _, list := range lists {
		for _, c := range list {
			e, wrote, err := changedEntry(c)
			if err != nil {
				return nil, err
			}
			if !wrote || e.Data.Type != xdr.LedgerEntryTypeContractCode {
				continue
			}
			cc := e.Data.MustContractCode()
			if len(cc.Code) == 0 {
				return nil, fmt.Errorf("%w: contract code entry without code", ErrInvalidData)
			}
			if got := sha256.Sum256(cc.Code); got != [32]byte(cc.Hash) {
				return nil, fmt.Errorf("%w: contract code sha256 mismatch", ErrInvalidData)
			}
			h := [32]byte(cc.Hash)
			if seen[h] {
				continue
			}
			seen[h] = true
			out = append(out, Module{Hash: h, Code: cc.Code, Ledger: l.Sequence})
		}
	}
	return out, nil
}

// changedEntry reports the entry a change wrote. wrote=false is an entry the
// ledger read or removed, not one it created; an unknown change type is an
// error, never a skip.
func changedEntry(c xdr.LedgerEntryChange) (entry xdr.LedgerEntry, wrote bool, err error) {
	switch c.Type {
	case xdr.LedgerEntryChangeTypeLedgerEntryCreated:
		if c.Created == nil {
			return entry, false, fmt.Errorf("%w: Created without an entry", ErrUnknownXDR)
		}
		return *c.Created, true, nil
	case xdr.LedgerEntryChangeTypeLedgerEntryUpdated:
		if c.Updated == nil {
			return entry, false, fmt.Errorf("%w: Updated without an entry", ErrUnknownXDR)
		}
		return *c.Updated, true, nil
	case xdr.LedgerEntryChangeTypeLedgerEntryRestored:
		if c.Restored == nil {
			return entry, false, fmt.Errorf("%w: Restored without an entry", ErrUnknownXDR)
		}
		return *c.Restored, true, nil
	case xdr.LedgerEntryChangeTypeLedgerEntryState, xdr.LedgerEntryChangeTypeLedgerEntryRemoved:
		return entry, false, nil
	default:
		return entry, false, fmt.Errorf("%w: LedgerEntryChangeType %d", ErrUnknownXDR, c.Type)
	}
}

func header(meta xdr.LedgerCloseMeta) (xdr.LedgerHeaderHistoryEntry, error) {
	switch meta.V {
	case 0:
		return meta.MustV0().LedgerHeader, nil
	case 1:
		return meta.MustV1().LedgerHeader, nil
	case 2:
		return meta.MustV2().LedgerHeader, nil
	default:
		return xdr.LedgerHeaderHistoryEntry{}, fmt.Errorf("%w: LedgerCloseMeta v%d", ErrUnknownXDR, meta.V)
	}
}

type extractor struct {
	assets     []Asset
	seenAsset  map[Asset]bool
	domains    map[string]string
	domainSeen []string // accounts in first-seen order
	approvals  []Approval
}

func newExtractor() *extractor {
	return &extractor{seenAsset: map[Asset]bool{}, domains: map[string]string{}}
}

func (x *extractor) facts() Facts {
	f := Facts{Assets: x.assets, Approvals: x.approvals}
	for _, a := range x.domainSeen {
		f.HomeDomains = append(f.HomeDomains, HomeDomain{Account: a, Domain: x.domains[a]})
	}
	return f
}

// ledger walks every LedgerEntryChanges list in the meta and then the contract
// events. Fee and upgrade changes cannot touch trustlines or home domains
// today, but walking them keeps the walk exhaustive if that ever changes.
func (x *extractor) ledger(meta xdr.LedgerCloseMeta) error {
	parts, err := splitMeta(meta)
	if err != nil {
		return err
	}
	for _, l := range parts.changes {
		if err := x.changes(l); err != nil {
			return err
		}
	}
	for _, tm := range parts.txMetas {
		events, err := txContractEvents(tm)
		if err != nil {
			return err
		}
		for _, ev := range events {
			a, ok, err := approveEvent(ev)
			if err != nil {
				return err
			}
			if ok {
				x.approvals = append(x.approvals, a)
			}
		}
	}
	return nil
}

// ledgerParts is one meta split into every change list the extractor walks, in
// apply order, and the transaction metas that carry contract events.
type ledgerParts struct {
	changes []xdr.LedgerEntryChanges
	txMetas []xdr.TransactionMeta // successful transactions only
}

func splitMeta(meta xdr.LedgerCloseMeta) (ledgerParts, error) {
	var p ledgerParts
	var upgrades []xdr.UpgradeEntryMeta
	var applied []xdr.LedgerEntryChanges
	// add records one transaction. Fee processing is charged whether or not
	// the transaction succeeded, so it is always walked. The apply metadata of
	// a transaction that did not succeed describes operations the ledger rolled
	// back: projecting it would report a home domain, trustline, contract write
	// or allowance that does not exist. It is still decoded, so a version this
	// package cannot read halts instead of being skipped with the failure.
	add := func(result xdr.TransactionResult, apply xdr.TransactionMeta, fee ...xdr.LedgerEntryChanges) error {
		p.changes = append(p.changes, fee...)
		l, err := txChanges(apply)
		if err != nil {
			return err
		}
		if !result.Successful() {
			return nil
		}
		p.txMetas = append(p.txMetas, apply)
		applied = append(applied, l...)
		return nil
	}
	switch meta.V {
	case 0:
		v := meta.MustV0()
		for _, t := range v.TxProcessing {
			if err := add(t.Result.Result, t.TxApplyProcessing, t.FeeProcessing); err != nil {
				return p, err
			}
		}
		upgrades = v.UpgradesProcessing
	case 1:
		v := meta.MustV1()
		for _, t := range v.TxProcessing {
			if err := add(t.Result.Result, t.TxApplyProcessing, t.FeeProcessing); err != nil {
				return p, err
			}
		}
		upgrades = v.UpgradesProcessing
	case 2:
		v := meta.MustV2()
		for _, t := range v.TxProcessing {
			if err := add(t.Result.Result, t.TxApplyProcessing, t.FeeProcessing, t.PostTxApplyFeeProcessing); err != nil {
				return p, err
			}
		}
		upgrades = v.UpgradesProcessing
	default:
		return p, fmt.Errorf("%w: LedgerCloseMeta v%d", ErrUnknownXDR, meta.V)
	}
	p.changes = append(p.changes, applied...)
	for _, u := range upgrades {
		p.changes = append(p.changes, u.Changes)
	}
	return p, nil
}

// changeLists returns every LedgerEntryChanges list in one meta, in the order
// the ledger applied them: fee processing, transaction apply (each version's
// own layout), post-transaction fee, then upgrades.
func changeLists(meta xdr.LedgerCloseMeta) ([]xdr.LedgerEntryChanges, error) {
	p, err := splitMeta(meta)
	if err != nil {
		return nil, err
	}
	return p.changes, nil
}

// txContractEvents returns the contract events a transaction's operations
// emitted, in operation order. TransactionMeta versions before Soroban (0-2)
// carry none. For V4 the transaction-level Events list is deliberately not
// walked: those are fee/refund stages, not operation events.
func txContractEvents(tm xdr.TransactionMeta) ([]xdr.ContractEvent, error) {
	switch tm.V {
	case 0, 1, 2:
		return nil, nil
	case 3:
		meta := tm.MustV3().SorobanMeta
		if meta == nil {
			return nil, nil
		}
		return meta.Events, nil
	case 4:
		var out []xdr.ContractEvent
		for _, op := range tm.MustV4().Operations {
			out = append(out, op.Events...)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("%w: TransactionMeta v%d", ErrUnknownXDR, tm.V)
	}
}

// approveEvent decodes one contract event as a SEP-41 approve event.
// ok=false means the event is not an account allowance (a different topic, a
// contract owner/spender, a non-SEP-41 encoding, or a negative amount): token
// contracts emit arbitrary events, so that is not an XDR error. An event shape
// this package cannot interpret at all (unknown type or body version, contract
// event without a contract id) halts ingestion instead of being skipped.
func approveEvent(ev xdr.ContractEvent) (Approval, bool, error) {
	switch ev.Type {
	case xdr.ContractEventTypeSystem, xdr.ContractEventTypeDiagnostic:
		return Approval{}, false, nil
	case xdr.ContractEventTypeContract:
	default:
		return Approval{}, false, fmt.Errorf("%w: ContractEventType %d", ErrUnknownXDR, ev.Type)
	}
	if ev.ContractId == nil {
		return Approval{}, false, fmt.Errorf("%w: contract event without a contract id", ErrInvalidData)
	}
	if ev.Body.V != 0 {
		return Approval{}, false, fmt.Errorf("%w: ContractEventBody v%d", ErrUnknownXDR, ev.Body.V)
	}
	body := ev.Body.MustV0()
	if len(body.Topics) < 3 {
		return Approval{}, false, nil
	}
	name, ok := body.Topics[0].GetSym()
	if !ok || string(name) != "approve" {
		return Approval{}, false, nil
	}
	owner, ok, err := accountAddress(body.Topics[1])
	if err != nil {
		return Approval{}, false, err
	}
	if !ok {
		return Approval{}, false, nil
	}
	spender, ok, err := accountAddress(body.Topics[2])
	if err != nil {
		return Approval{}, false, err
	}
	if !ok {
		return Approval{}, false, nil
	}
	amt, expiration, ok := approveData(body.Data)
	if !ok {
		return Approval{}, false, nil
	}
	if int64(amt.Hi) < 0 {
		// An allowance cannot be negative; do not project a value the spec
		// does not define.
		return Approval{}, false, nil
	}
	token, err := strkey.Encode(strkey.VersionByteContract, ev.ContractId[:])
	if err != nil {
		return Approval{}, false, fmt.Errorf("%w: contract id: %v", ErrInvalidData, err)
	}
	return Approval{
		Token: token, Owner: owner, Spender: spender,
		Amount: amount.String128Raw(amt), ExpirationLedger: uint32(expiration),
	}, true, nil
}

// accountAddress returns the G... account for an account or muxed-account
// ScAddress, ok=false for any other address type (contract, pool, ...).
func accountAddress(v xdr.ScVal) (string, bool, error) {
	addr, ok := v.GetAddress()
	if !ok {
		return "", false, nil
	}
	switch addr.Type {
	case xdr.ScAddressTypeScAddressTypeAccount, xdr.ScAddressTypeScAddressTypeMuxedAccount:
	default:
		return "", false, nil
	}
	s, err := addr.String()
	if err != nil {
		return "", false, fmt.Errorf("%w: address: %v", ErrInvalidData, err)
	}
	if len(s) > 0 && s[0] == 'M' {
		m, err := strkey.DecodeMuxedAccount(s)
		if err != nil {
			return "", false, fmt.Errorf("%w: muxed address: %v", ErrInvalidData, err)
		}
		account, err := m.AccountID()
		if err != nil {
			return "", false, fmt.Errorf("%w: muxed address: %v", ErrInvalidData, err)
		}
		s = account
	}
	if _, err := entity.NormalizeKey(entity.Account, s); err != nil {
		return "", false, fmt.Errorf("%w: owner/spender: %v", ErrInvalidData, err)
	}
	return s, true, nil
}

// approveData reads the SEP-41 approve payload in either the Vec
// [amount, live_until_ledger] or the Map {amount, live_until_ledger} form.
func approveData(data xdr.ScVal) (xdr.Int128Parts, xdr.Uint32, bool) {
	var amt xdr.Int128Parts
	var expiration xdr.Uint32
	if vec, ok := data.GetVec(); ok && vec != nil {
		if len(*vec) != 2 {
			return amt, expiration, false
		}
		a, okA := (*vec)[0].GetI128()
		e, okE := (*vec)[1].GetU32()
		if !okA || !okE {
			return amt, expiration, false
		}
		return a, e, true
	}
	if m, ok := data.GetMap(); ok && m != nil {
		var gotAmount, gotExpiration bool
		for _, entry := range *m {
			key, ok := entry.Key.GetSym()
			if !ok {
				continue
			}
			switch string(key) {
			case "amount":
				amt, gotAmount = entry.Val.GetI128()
			case "live_until_ledger":
				expiration, gotExpiration = entry.Val.GetU32()
			}
		}
		return amt, expiration, gotAmount && gotExpiration
	}
	return amt, expiration, false
}

func txChanges(tm xdr.TransactionMeta) ([]xdr.LedgerEntryChanges, error) {
	var out []xdr.LedgerEntryChanges
	switch tm.V {
	case 0:
		for _, op := range tm.MustOperations() {
			out = append(out, op.Changes)
		}
	case 1:
		v := tm.MustV1()
		out = append(out, v.TxChanges)
		for _, op := range v.Operations {
			out = append(out, op.Changes)
		}
	case 2:
		v := tm.MustV2()
		out = append(out, v.TxChangesBefore)
		for _, op := range v.Operations {
			out = append(out, op.Changes)
		}
		out = append(out, v.TxChangesAfter)
	case 3:
		v := tm.MustV3()
		out = append(out, v.TxChangesBefore)
		for _, op := range v.Operations {
			out = append(out, op.Changes)
		}
		out = append(out, v.TxChangesAfter)
	case 4:
		v := tm.MustV4()
		out = append(out, v.TxChangesBefore)
		for _, op := range v.Operations {
			out = append(out, op.Changes)
		}
		out = append(out, v.TxChangesAfter)
	default:
		return nil, fmt.Errorf("%w: TransactionMeta v%d", ErrUnknownXDR, tm.V)
	}
	return out, nil
}

// changes handles one list. stellar-core writes an entry's prior State (or
// Restored) right before its Updated, so prior home domains are tracked per list.
func (x *extractor) changes(list xdr.LedgerEntryChanges) error {
	prior := map[string]string{}
	for _, c := range list {
		switch c.Type {
		case xdr.LedgerEntryChangeTypeLedgerEntryCreated:
			if err := x.entry(*c.Created, nil); err != nil {
				return err
			}
		case xdr.LedgerEntryChangeTypeLedgerEntryUpdated:
			if err := x.entry(*c.Updated, prior); err != nil {
				return err
			}
		case xdr.LedgerEntryChangeTypeLedgerEntryState:
			if err := remember(*c.State, prior); err != nil {
				return err
			}
		case xdr.LedgerEntryChangeTypeLedgerEntryRestored:
			if err := remember(*c.Restored, prior); err != nil {
				return err
			}
		case xdr.LedgerEntryChangeTypeLedgerEntryRemoved:
			// Removals (merged accounts, deleted trustlines) are not Phase 1 inputs.
		default:
			return fmt.Errorf("%w: LedgerEntryChangeType %d", ErrUnknownXDR, c.Type)
		}
	}
	return nil
}

func remember(e xdr.LedgerEntry, prior map[string]string) error {
	if e.Data.Type != xdr.LedgerEntryTypeAccount {
		return nil
	}
	acct := e.Data.MustAccount()
	addr, err := address(acct.AccountId)
	if err != nil {
		return err
	}
	prior[addr] = string(acct.HomeDomain)
	return nil
}

// entry records facts from a created (prior == nil) or updated entry.
func (x *extractor) entry(e xdr.LedgerEntry, prior map[string]string) error {
	switch e.Data.Type {
	case xdr.LedgerEntryTypeAccount:
		acct := e.Data.MustAccount()
		addr, err := address(acct.AccountId)
		if err != nil {
			return err
		}
		d := string(acct.HomeDomain)
		if prior == nil {
			if d == "" {
				return nil
			}
		} else if old, ok := prior[addr]; ok && old == d {
			return nil
		}
		// An update with no prior State is reported, not assumed unchanged.
		if _, ok := x.domains[addr]; !ok {
			x.domainSeen = append(x.domainSeen, addr)
		}
		x.domains[addr] = d
	case xdr.LedgerEntryTypeTrustline:
		if prior != nil {
			return nil
		}
		a, ok, err := trustlineAsset(e.Data.MustTrustLine().Asset)
		if err != nil || !ok {
			return err
		}
		if !x.seenAsset[a] {
			x.seenAsset[a] = true
			x.assets = append(x.assets, a)
		}
	}
	return nil
}

// trustlineAsset returns ok=false for pool-share trustlines, which have no code.
func trustlineAsset(t xdr.TrustLineAsset) (Asset, bool, error) {
	var code []byte
	var issuer xdr.AccountId
	switch t.Type {
	case xdr.AssetTypeAssetTypeCreditAlphanum4:
		a := t.MustAlphaNum4()
		code, issuer = a.AssetCode[:], a.Issuer
	case xdr.AssetTypeAssetTypeCreditAlphanum12:
		a := t.MustAlphaNum12()
		code, issuer = a.AssetCode[:], a.Issuer
	case xdr.AssetTypeAssetTypePoolShare:
		return Asset{}, false, nil
	case xdr.AssetTypeAssetTypeNative:
		return Asset{}, false, fmt.Errorf("%w: native trustline", ErrInvalidData)
	default:
		return Asset{}, false, fmt.Errorf("%w: AssetType %d", ErrUnknownXDR, t.Type)
	}
	iss, err := address(issuer)
	if err != nil {
		return Asset{}, false, err
	}
	c := string(bytes.TrimRight(code, "\x00"))
	// The canonical key check rejects embedded NULs and non-alphanumerics.
	if _, err := entity.NormalizeKey(entity.Asset, c+":"+iss); err != nil {
		return Asset{}, false, fmt.Errorf("%w: asset code: %v", ErrInvalidData, err)
	}
	return Asset{Code: c, Issuer: iss}, true, nil
}

func address(id xdr.AccountId) (string, error) {
	a, err := id.GetAddress()
	if err != nil || a == "" {
		return "", fmt.Errorf("%w: account id: %v", ErrUnknownXDR, err)
	}
	return a, nil
}

// NormalizeMuxedAccount extracts the underlying G... account from an
// xdr.MuxedAccount and preserves any muxed memo ID separately.
func NormalizeMuxedAccount(m xdr.MuxedAccount) (account string, memoID uint64, hasMemo bool, err error) {
	switch m.Type {
	case xdr.CryptoKeyTypeKeyTypeEd25519:
		account, err = address(m.ToAccountId())
		if err != nil {
			return "", 0, false, err
		}
	case xdr.CryptoKeyTypeKeyTypeMuxedEd25519:
		if m.Med25519 == nil {
			return "", 0, false, fmt.Errorf("%w: muxed account missing body", ErrUnknownXDR)
		}
		account, err = address(m.ToAccountId())
		if err != nil {
			return "", 0, false, err
		}
		memoID = uint64(m.Med25519.Id)
		hasMemo = true
	default:
		return "", 0, false, fmt.Errorf("%w: unknown muxed account type %v", ErrUnknownXDR, m.Type)
	}
	if _, err := entity.NormalizeKey(entity.Account, account); err != nil {
		return "", 0, false, fmt.Errorf("%w: account: %v", ErrInvalidData, err)
	}
	return account, memoID, hasMemo, nil
}

// AccountKey returns the base64 XDR LedgerKey of a G... account, for RPC
// getLedgerEntries.
func AccountKey(account string) (string, error) {
	if _, err := entity.NormalizeKey(entity.Account, account); err != nil {
		return "", fmt.Errorf("%w: account: %v", ErrInvalidData, err)
	}
	var id xdr.AccountId
	if err := id.SetAddress(account); err != nil {
		return "", fmt.Errorf("%w: account: %v", ErrInvalidData, err)
	}
	var key xdr.LedgerKey
	if err := key.SetAccount(id); err != nil {
		return "", fmt.Errorf("%w: account key: %v", ErrInvalidData, err)
	}
	return xdr.MarshalBase64(key)
}

// AccountHomeDomain decodes a base64 LedgerEntryData (getLedgerEntries
// `xdr`), requires it to be the given account's entry and returns its
// home_domain (empty when unset). The value is untrusted.
func AccountHomeDomain(account, entryData string) (string, error) {
	var d xdr.LedgerEntryData
	if err := xdr.SafeUnmarshalBase64(entryData, &d); err != nil {
		return "", fmt.Errorf("%w: %v", ErrUnknownXDR, err)
	}
	again, err := xdr.MarshalBase64(d)
	if err != nil || again != entryData {
		return "", fmt.Errorf("%w: re-encoding differs", ErrUnknownXDR)
	}
	if d.Type != xdr.LedgerEntryTypeAccount {
		return "", fmt.Errorf("%w: entry is not an account", ErrInvalidData)
	}
	acct := d.MustAccount()
	addr, err := address(acct.AccountId)
	if err != nil {
		return "", err
	}
	if addr != account {
		return "", fmt.Errorf("%w: entry is for another account", ErrInvalidData)
	}
	return string(acct.HomeDomain), nil
}

// IssuerFlags holds the Stellar account authorization bitflags extracted from
// an AccountEntry's Flags bitmask (xdr.AccountFlags).
type IssuerFlags struct {
	Raw                 uint32
	AuthRequired        bool
	AuthRevocable       bool
	AuthImmutable       bool
	AuthClawbackEnabled bool
}

// Names returns the set flag names in canonical bit order.
func (f IssuerFlags) Names() []string {
	var out []string
	if f.AuthRequired {
		out = append(out, "AUTH_REQUIRED")
	}
	if f.AuthRevocable {
		out = append(out, "AUTH_REVOCABLE")
	}
	if f.AuthImmutable {
		out = append(out, "AUTH_IMMUTABLE")
	}
	if f.AuthClawbackEnabled {
		out = append(out, "AUTH_CLAWBACK_ENABLED")
	}
	return out
}

// ExtractAccountFlags decodes the four Stellar account authorization bitflags
// (AUTH_REQUIRED=0x1, AUTH_REVOCABLE=0x2, AUTH_IMMUTABLE=0x4,
// AUTH_CLAWBACK_ENABLED=0x8) from a raw AccountEntry flags bitmask.
func ExtractAccountFlags(flags uint32) IssuerFlags {
	return IssuerFlags{
		Raw:                 flags,
		AuthRequired:        flags&uint32(xdr.AccountFlagsAuthRequiredFlag) != 0,
		AuthRevocable:       flags&uint32(xdr.AccountFlagsAuthRevocableFlag) != 0,
		AuthImmutable:       flags&uint32(xdr.AccountFlagsAuthImmutableFlag) != 0,
		AuthClawbackEnabled: flags&uint32(xdr.AccountFlagsAuthClawbackEnabledFlag) != 0,
	}
}

// AccountFlags decodes a base64 LedgerEntryData (getLedgerEntries `xdr`),
// requires it to be the given account's entry, and returns its authorization
// bitflags.
func AccountFlags(account, entryData string) (IssuerFlags, error) {
	var d xdr.LedgerEntryData
	if err := xdr.SafeUnmarshalBase64(entryData, &d); err != nil {
		return IssuerFlags{}, fmt.Errorf("%w: %v", ErrUnknownXDR, err)
	}
	again, err := xdr.MarshalBase64(d)
	if err != nil || again != entryData {
		return IssuerFlags{}, fmt.Errorf("%w: re-encoding differs", ErrUnknownXDR)
	}
	if d.Type != xdr.LedgerEntryTypeAccount {
		return IssuerFlags{}, fmt.Errorf("%w: entry is not an account", ErrInvalidData)
	}
	acct := d.MustAccount()
	addr, err := address(acct.AccountId)
	if err != nil {
		return IssuerFlags{}, err
	}
	if addr != account {
		return IssuerFlags{}, fmt.Errorf("%w: entry is for another account", ErrInvalidData)
	}
	return ExtractAccountFlags(uint32(acct.Flags)), nil
}

// ContractEffect identifies a successful upload or WASM deployment.
// ContractID is empty for uploads.
type ContractEffect struct {
	WasmHash   [32]byte
	ContractID string
}

// ContractAndWasm extracts the effect of an operation paired with its own
// transaction result and apply metadata. The network assigned the address:
// use the returned contract ID, never the salt or an event's emitter.
func ContractAndWasm(op xdr.Operation, result xdr.TransactionResult, meta xdr.TransactionMeta) (ContractEffect, bool, error) {
	var empty ContractEffect
	if !result.Successful() || op.Body.Type != xdr.OperationTypeInvokeHostFunction {
		return empty, false, nil
	}
	invoke := op.Body.InvokeHostFunctionOp
	if invoke == nil {
		return empty, false, ErrInvalidData
	}
	fn := invoke.HostFunction
	var executable xdr.ContractExecutable
	switch fn.Type {
	case xdr.HostFunctionTypeHostFunctionTypeUploadContractWasm:
		if fn.Wasm == nil || len(*fn.Wasm) == 0 {
			return empty, false, ErrInvalidData
		}
		return ContractEffect{WasmHash: sha256.Sum256(*fn.Wasm)}, true, nil
	case xdr.HostFunctionTypeHostFunctionTypeCreateContract:
		if fn.CreateContract == nil {
			return empty, false, ErrInvalidData
		}
		executable = fn.CreateContract.Executable
	case xdr.HostFunctionTypeHostFunctionTypeCreateContractV2:
		if fn.CreateContractV2 == nil {
			return empty, false, ErrInvalidData
		}
		executable = fn.CreateContractV2.Executable
	case xdr.HostFunctionTypeHostFunctionTypeInvokeContract:
		return empty, false, nil
	default:
		return empty, false, ErrUnknownXDR
	}
	if executable.Type != xdr.ContractExecutableTypeContractExecutableWasm {
		return empty, false, nil
	}
	if executable.WasmHash == nil {
		return empty, false, ErrInvalidData
	}
	var value *xdr.ScVal
	switch meta.V {
	case 3:
		if meta.V3 != nil && meta.V3.SorobanMeta != nil {
			value = &meta.V3.SorobanMeta.ReturnValue
		}
	case 4:
		if meta.V4 != nil && meta.V4.SorobanMeta != nil {
			value = meta.V4.SorobanMeta.ReturnValue
		}
	default:
		return empty, false, ErrUnknownXDR
	}
	if value == nil || value.Type != xdr.ScValTypeScvAddress || value.Address == nil || value.Address.Type != xdr.ScAddressTypeScAddressTypeContract || value.Address.ContractId == nil {
		return empty, false, ErrInvalidData
	}
	id, err := strkey.Encode(strkey.VersionByteContract, value.Address.ContractId[:])
	if err != nil {
		return empty, false, ErrInvalidData
	}
	return ContractEffect{WasmHash: *executable.WasmHash, ContractID: id}, true, nil
}
