#!/bin/sh
# ipmi_sim chassis control hook for the simulated host behind the test BMC.
# Called as "get power boot ..." or "set power 0|1" / "set boot DEVICE"; the host's power
# state and boot device live in files in $AETH_IPMI_STATE. While $AETH_IPMI_STATE/frozen exists the
# host ignores power commands, to simulate a BMC that acknowledges an action that never happens.
d=${AETH_IPMI_STATE:-/tmp/aeth-ipmi}
[ -f "$d/power" ] || echo 1 > "$d/power"
[ -f "$d/boot" ] || echo default > "$d/boot"
op=$1; shift 1
if [ "$op" = get ]; then
  for p in "$@"; do
    case $p in
      power) echo "power:$(cat "$d/power")" ;;
      boot) echo "boot:$(cat "$d/boot")" ;;
    esac
  done
else
  while [ $# -gt 1 ]; do
    case $1 in
      power) [ -e "$d/frozen" ] || echo "$2" > "$d/power" ;;
      boot) echo "$2" > "$d/boot" ;;
    esac
    shift 2
  done
fi
