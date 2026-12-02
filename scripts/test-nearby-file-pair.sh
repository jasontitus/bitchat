#!/bin/bash
# Run after building for testing and installing the same app on both unlocked iPhones.
set -eu
if [[ $# != 4 || $1 == "$2" ]]; then
  echo "usage: bash $0 SENDER_UDID RECEIVER_UDID APP_BUNDLE_ID PATH_TO_XCTESTRUN" >&2
  exit 2
fi
sender=$1 receiver=$2 bundle=$3 tests=$4
artifacts=$(mktemp -d "${TMPDIR:-/tmp}/bitchat-pair.XXXXXXXX")
echo "Paired test logs and xcresults: $artifacts"
run=$(uuidgen | tr '[:lower:]' '[:upper:]')
container=(--domain-type appDataContainer --domain-identifier "$bundle")
copy_to() {
  xcrun devicectl device copy to --device "$1" "${container[@]}" --source "$2" --destination "tmp/$3" --quiet --timeout 12
}
launch_test() {
  xcodebuild test-without-building -xctestrun "$tests" -destination "id=$1" -parallel-testing-enabled NO \
    -only-testing:bitchatTests_iOS/NearbyFilePairedDeviceTests/testPairedPrivateChatFile \
    -resultBundlePath "$artifacts/$2.xcresult" >"$artifacts/$2.log" 2>&1
}
for entry in "send:$sender" "receive:$receiver"; do
  role=${entry%%:*}; device=${entry#*:}
  printf '%s %s\n' "$role" "$run" > "$artifacts/$role.role"
  copy_to "$device" "$artifacts/$role.role" nearby-file-test-role
done
launch_test "$sender" sender & send_pid=$!
launch_test "$receiver" receiver & receive_pid=$!
# Rendezvous only on public Noise identities. Offers, secrets, acknowledgements and file
# data must all travel over the actual device radios for the tests to pass.
exchange_key() {
  local from=$1 to=$2 role=$3 path="$artifacts/$3.pub" deadline=$((SECONDS + 110))
  until xcrun devicectl device copy from --device "$from" "${container[@]}" --source "tmp/paired-$run-self" \
      --destination "$path" --quiet --timeout 5 2>/dev/null && [[ $(wc -c < "$path") -eq 64 ]]; do
    (( SECONDS < deadline )) || { echo "$role did not publish its test identity" >&2; return 1; }
    sleep 1
  done
  copy_to "$to" "$path" "paired-$run-peer"
}
exchange_key "$sender" "$receiver" sender & one=$!
exchange_key "$receiver" "$sender" receiver & two=$!
status=0
for pid in "$one" "$two" "$send_pid" "$receive_pid"; do wait "$pid" || status=1; done
for role in sender receiver; do
  tail -12 "$artifacts/$role.log"
  grep -Eq 'Executed 1 test, with 0 failures|Executed 1 test, with 0 skips and 0 failures' "$artifacts/$role.log" || status=1
done
exit "$status"
