#!/bin/sh
# Offline test suite for scripts/publish-snapshot.sh.
#
# Stubs curl, gh and the snapshot verifier so the script never reaches the
# network or the GitHub API. Run from anywhere: scripts/publish-snapshot-test.sh
set -eu

here=$(cd -- "$(dirname -- "$0")" && pwd)
script="$here/publish-snapshot.sh"
[ -f "$script" ] || { echo "FAIL: $script not found" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT INT TERM

fail() {
	echo "FAIL: $*" >&2
	exit 1
}
pass() {
	echo "ok: $*"
}

stub_bin="$work/bin"
mkdir -p "$stub_bin"

cat > "$stub_bin/verify" <<'EOF'
#!/bin/sh
file=""
while [ $# -gt 0 ]; do
	case "$1" in
		-file) file=$2; shift 2 ;;
		*) shift ;;
	esac
done
if [ "${FAKE_VERIFY_MODE:-ok}" = "fail" ]; then
	echo "snapshot-verify: bad signature" >&2
	exit 1
fi
case "$file" in
	*live.json) version=${FAKE_LIVE_VERSION:-0} ;;
	*) version=${FAKE_LOCAL_VERSION:-0} ;;
esac
echo "network=public version=$version key_id=test-key"
EOF
chmod +x "$stub_bin/verify"

cat > "$stub_bin/gh" <<'EOF'
#!/bin/sh
echo "gh $*" >> "${STUB_LOG:?}"
exit 0
EOF
chmod +x "$stub_bin/gh"

cat > "$stub_bin/curl" <<'EOF'
#!/bin/sh
echo "curl $*" >> "${STUB_LOG:?}"
out=""
while [ $# -gt 0 ]; do
	case "$1" in
		-o) out=$2; shift 2 ;;
		*) shift ;;
	esac
done
[ -n "$out" ] && printf '{"live":true}\n' > "$out"
exit 0
EOF
chmod +x "$stub_bin/curl"

key=0000000000000000000000000000000000000000000000000000000000000000

# run_publish <case-dir> [extra VAR=value ...]
# Sets $code and $out from one publish-snapshot.sh run with stubbed tools.
run_publish() {
	case_dir=$1
	shift
	log="$case_dir/calls.log"
	: > "$log"
	set +e
	out=$(env CI="" PATH="$stub_bin:$PATH" STUB_LOG="$log" \
		SNAPSHOT_DIR="$case_dir/snapshots" \
		SNAPSHOT_PUBLIC_KEY="$key" \
		GH_TOKEN=test-token \
		SNAPSHOT_VERIFY="$stub_bin/verify" \
		"$@" sh "$script" 2>&1)
	code=$?
	set -e
}

assert_no_upload() {
	if grep -q '^gh release ' "$log"; then
		fail "$1: unexpected GitHub call: $(cat "$log")"
	fi
}

# 1. Missing snapshot directory aborts before verification or upload.
case_dir="$work/missing-dir"
mkdir -p "$case_dir"
run_publish "$case_dir"
[ "$code" -ne 0 ] || fail "missing dir: expected non-zero exit, got 0: $out"
printf '%s\n' "$out" | grep -q 'not found' || fail "missing dir: output lacks reason: $out"
assert_no_upload "missing dir"
pass "missing snapshot dir aborts"

# 2. Failed verification aborts before any GitHub call.
case_dir="$work/verify-fail"
mkdir -p "$case_dir/snapshots"
printf '{"placeholder":true}\n' > "$case_dir/snapshots/snapshot-public-latest.json"
run_publish "$case_dir" FAKE_VERIFY_MODE=fail FAKE_LOCAL_VERSION=5
[ "$code" -ne 0 ] || fail "failed verify: expected non-zero exit, got 0: $out"
printf '%s\n' "$out" | grep -q 'verification failed' || fail "failed verify: output lacks reason: $out"
assert_no_upload "failed verify"
pass "failed snapshot-verify aborts"

# 3. Equal or lower local version aborts without upload.
for versions in "5 5" "4 5"; do
	local_version=${versions%% *}
	live_version=${versions#* }
	case_dir="$work/no-bump-$local_version-$live_version"
	mkdir -p "$case_dir/snapshots"
	printf '{"placeholder":true}\n' > "$case_dir/snapshots/snapshot-public-latest.json"
	run_publish "$case_dir" FAKE_LOCAL_VERSION="$local_version" FAKE_LIVE_VERSION="$live_version"
	[ "$code" -eq 0 ] || fail "local $local_version live $live_version: exit $code: $out"
	printf '%s\n' "$out" | grep -q 'nothing to do' || fail "local $local_version live $live_version: output lacks reason: $out"
	assert_no_upload "local $local_version live $live_version"
	pass "local version $local_version <= live $live_version does not upload"
done

echo "all publish-snapshot tests passed"
