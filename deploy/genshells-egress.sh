#!/bin/sh
set -e
for ipt in iptables ip6tables; do
  $ipt -N GENSHELLS_OUT 2>/dev/null || $ipt -F GENSHELLS_OUT
  $ipt -A GENSHELLS_OUT -o lo -j ACCEPT
  $ipt -A GENSHELLS_OUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  $ipt -A GENSHELLS_OUT -j DROP
  $ipt -C OUTPUT -m owner --uid-owner genshell -j GENSHELLS_OUT 2>/dev/null || $ipt -I OUTPUT 1 -m owner --uid-owner genshell -j GENSHELLS_OUT
done
