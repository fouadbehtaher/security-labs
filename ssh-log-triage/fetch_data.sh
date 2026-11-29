#!/bin/sh
# Downloads the public Loghub OpenSSH 2k sample (not redistributed here; see Loghub's license).
set -e
curl -sL -o OpenSSH_2k.log https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log
sha256sum OpenSSH_2k.log
