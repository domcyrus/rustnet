#!/usr/bin/env bash
set -euo pipefail

existing="$(gh release view "$TAG" --repo "$GITHUB_REPOSITORY" --json assets --jq '.assets[].name')"

# Expand the same globs for validation and upload. Asset names have no whitespace.
# shellcheck disable=SC2086
files=( $FILES )
if [[ "${VALIDATE_WINDOWS:-false}" == true ]]; then
    EXISTING_ASSETS="$existing" python3 "$(dirname "${BASH_SOURCE[0]}")/validate-windows.py" \
        "$TAG" "$GITHUB_REPOSITORY" "$OVERWRITE" "${files[@]}"
fi

# Use the validated snapshot; without explicit overwrite an asset appearing
# after the snapshot must cause an upload conflict rather than be clobbered.
for file in "${files[@]}"; do
    name="$(basename "$file")"
    if [[ "$OVERWRITE" != true ]] && grep -qxF -- "$name" <<< "$existing"; then
        echo "Skipping $name: already on release $TAG (set overwrite_assets to replace it)"
        continue
    fi
    if [[ "$OVERWRITE" == true ]]; then
        gh release upload "$TAG" "$file" --repo "$GITHUB_REPOSITORY" --clobber
    else
        gh release upload "$TAG" "$file" --repo "$GITHUB_REPOSITORY"
    fi
done
