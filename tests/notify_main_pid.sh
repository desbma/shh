#!/bin/sh
# Make a child the main process of the notify unit, after moving another child to a scope outside the unit
set -eu

sleep infinity &
main_pid=$!
systemd-run --scope --quiet --unit=shh-notify-test-escaped sh -c 'sleep infinity &'
systemd-notify --ready "MAINPID=$main_pid"
wait "$main_pid"
