#!/bin/sh
# openrc-stopnow.sh <times>: starts the bot's OpenRC service and stops it at
# once, that many times, and counts how often a bot still runs 5 s after a
# stop OpenRC called done. The stop then comes while shentu --confine is
# becoming the shentu account: one lost there leaves a bot nothing supervises.
# Run as root with the bot installed; the bot is stopped when it ends.
n=$1; left=0; i=0
rc-service shentu-bot stop > /dev/null 2>&1; sleep 2
pgrep -x shentu && { echo "FAIL: shentu runs before the first start"; exit 1; }
while [ $i -lt "$n" ]; do
	i=$((i + 1))
	rc-service shentu-bot start > start.txt 2>&1 || { cat start.txt; echo "FAIL: start $i"; exit 1; }
	rc-service shentu-bot stop > stop.txt 2>&1 || { cat stop.txt; echo "FAIL: stop $i"; exit 1; }
	w=0
	while pgrep -x shentu > /dev/null && [ $w -lt 5 ]; do w=$((w + 1)); sleep 1; done
	p=$(pgrep -x shentu) && { left=$((left + 1)); kill -KILL $p; sleep 1; }
done
echo "stopped at once: $left of $n bots stayed"
[ $left = 0 ]
