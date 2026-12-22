#!/bin/sh
# One sample per second: timestamp, per-CPU /proc/stat, RX/TX bytes of $IFACE.
# Stop with: touch /tmp/sam.stop   (the loop exits within one second).
IFACE=${IFACE:-eth1}
while [ ! -e /tmp/sam.stop ]; do
	echo "TS $(date +%s)"
	grep '^cpu' /proc/stat
	echo "RX $(cat /sys/class/net/$IFACE/statistics/rx_bytes)"
	echo "TX $(cat /sys/class/net/$IFACE/statistics/tx_bytes)"
	sleep 1
done
