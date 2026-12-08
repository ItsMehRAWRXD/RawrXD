#!/bin/bash
set -o pipefail
cd /workspace/rawrxd-preserve
M=rawrxd.git
TS=$(date +%Y%m%dT%H%M%S%z)
echo "start $TS"
git -C $M for-each-ref --format='%(refname)%09%(objectname)' > refs_manifest.tsv; echo "manifest_exit=$?"
wc -l refs_manifest.tsv
git -C $M fsck --connectivity-only --no-progress > fsck.log 2>&1; echo "fsck_exit=$?"
git -C $M bundle create /workspace/rawrxd-preserve/rawrxd_all_refs.bundle --all > bundle_create.log 2>&1; echo "bundle_create_exit=$?"
ls -l rawrxd_all_refs.bundle
sha256sum rawrxd_all_refs.bundle > rawrxd_all_refs.bundle.sha256; echo "sha_exit=$?"
git -C $M bundle verify /workspace/rawrxd-preserve/rawrxd_all_refs.bundle > bundle_verify.log 2>&1; echo "bundle_verify_exit=$?"
git bundle list-heads rawrxd_all_refs.bundle | awk '{print $2"\t"$1}' | sort > bundle_heads.tsv
sort refs_manifest.tsv > refs_manifest.sorted.tsv
diff refs_manifest.sorted.tsv bundle_heads.tsv > /dev/null; echo "bundle_heads_match_manifest_exit=$?"
rm -rf restore_test && mkdir restore_test
git init -q --bare restore_test/r.git && git -C restore_test/r.git fetch -q /workspace/rawrxd-preserve/rawrxd_all_refs.bundle '+refs/*:refs/*' > restore_fetch.log 2>&1; echo "restore_fetch_exit=$?"
git -C restore_test/r.git for-each-ref --format='%(refname)%09%(objectname)' | sort > restored_refs.tsv
diff refs_manifest.sorted.tsv restored_refs.tsv > restore_diff.txt; echo "restore_diff_exit=$?"
echo "restored_refs=$(wc -l < restored_refs.tsv) manifest_refs=$(wc -l < refs_manifest.sorted.tsv)"
git -C restore_test/r.git fsck --connectivity-only --no-progress > restore_fsck.log 2>&1; echo "restore_fsck_exit=$?"
echo "heads_restored=$(grep -c '^refs/heads/' restored_refs.tsv)"
echo "end $(date +%Y%m%dT%H%M%S%z)"
