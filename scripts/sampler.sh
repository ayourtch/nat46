#!/bin/sh
# CPU sampler used by the benchmark (runs on the router): 1 sample/second,
# timestamp + the nine cumulative /proc/stat cpu fields for each core.
i=0
while [ "$i" -lt 120 ]; do
  date +%s
  grep '^cpu' /proc/stat
  sleep 1
  i=$((i+1))
done
