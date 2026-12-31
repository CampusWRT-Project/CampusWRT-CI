#!/bin/sh
# SPDX-License-Identifier: MIT
# Each ucode action reacquires the ordered lock set and checks the reservation.
# Never invoke a service from a locked action.
set -eu
umask 077
owner() { ucode /lib/campusguard/owner_lease.uc "$@"; }
command=begin
case "$1" in
	screen) owner screen "$2"; exit ;;
	release-guard) target=none; command=release-guard ;;
	guard|none|mwan) target="$1" ;;
	confirm) owner confirm "$2"; exit ;;
	abort)
		# Only the matching, still activating grant can request a stop.
		# Give the daemon its normal shutdown window outside the locks.
		step="$(owner abort "$2")" || exit 1
		[ "$step" = stop ] || exit 0
		if [ -x /etc/init.d/campusmwan ]; then
			timeout 15 /etc/init.d/campusmwan stop || {
				owner recover "$2" activating
				exit 1
			}
		fi
		owner finish-abort "$2"
		exit ;;
	*) exit 1 ;;
esac
reservation="$(owner "$command" "$target")" || exit 1
read -r outgoing token <<EOF
$reservation
EOF
case "$outgoing" in
	active|pending) [ "$target" != mwan ] || printf '%s\n' "$token"; exit 0 ;;
esac
owner advance "$token" preparing
if [ "$outgoing" = mwan ] && [ -x /etc/init.d/campusmwan ]; then
	timeout 15 /etc/init.d/campusmwan stop || {
		owner recover "$token" fenced
		exit 1
	}
fi
owner advance "$token" fenced
owner advance "$token" quiesced
[ "$target" = none ] || printf '%s\n' "$token"
