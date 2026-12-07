#!/bin/sh
# Download the third-party data for the real-data eval into eval/external/ (git-ignored).
#   OTRF Security-Datasets, atomic Windows host recordings (MIT): ~56 MB
#   SigmaHQ sigma_core.zip + sigma_all_rules.zip, the baselines (Detection Rule License 1.1): ~4.6 MB
set -eu
cd "$(dirname "$0")"
mkdir -p external/otrf/zips external/otrf/metadata external/sigmahq/core external/sigmahq/all
BASE=https://raw.githubusercontent.com/OTRF/Security-Datasets/master
curl -sfL "https://api.github.com/repos/OTRF/Security-Datasets/git/trees/master?recursive=1" \
  | python3 -c 'import json,re,sys
for t in json.load(sys.stdin)["tree"]:
    p=t["path"]
    if re.match(r"datasets/atomic/windows/.*/host/.*\.zip$",p) or re.match(r"datasets/atomic/_metadata/.*\.yaml$",p): print(p)' \
  > external/otrf/paths.txt
while read -r p; do
  case "$p" in *.zip) d=zips ;; *) d=metadata ;; esac
  f="external/otrf/$d/$(basename "$p")"
  [ -s "$f" ] || curl -sfL -o "$f" "$BASE/$p" &
  while [ "$(jobs -r | wc -l)" -ge 8 ]; do sleep 0.2; done
done < external/otrf/paths.txt
wait
for pkg in core all_rules; do
  curl -sfL -o "external/sigmahq/sigma_$pkg.zip" "https://github.com/SigmaHQ/sigma/releases/latest/download/sigma_$pkg.zip"
done
unzip -o -q external/sigmahq/sigma_core.zip -d external/sigmahq/core
unzip -o -q external/sigmahq/sigma_all_rules.zip -d external/sigmahq/all
echo "OTRF zips: $(ls external/otrf/zips | wc -l)  metadata: $(ls external/otrf/metadata | wc -l)  SigmaHQ: core + all"
