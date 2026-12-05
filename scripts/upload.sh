#!/usr/bin/env bash
set -euo pipefail

export LC_ALL=C

endpoint=${OIDC_DROP_ENDPOINT%/}
audience=$OIDC_DROP_AUDIENCE

if [[ ! $endpoint =~ ^https://[^/@?#[:space:]]+(/[^?#[:space:]]*)?$ ]]; then
  echo 'endpoint must be an HTTPS upload base URL without credentials, a query, or a fragment' >&2
  exit 1
fi

files=()
variants=()
declare -A seen_variants=()

add_file() {
  local variant=$1 file=$2
  if [[ ! $variant =~ ^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$ ]]; then
    echo 'variant must use 1–128 ASCII letters, digits, dots, underscores or hyphens and cannot start with a dot' >&2
    exit 1
  fi
  if [[ -v seen_variants[$variant] ]]; then
    printf 'Duplicate variant: %s\n' "$variant" >&2
    exit 1
  fi
  if [[ ! -f $file || ! -r $file || ! -s $file ]]; then
    printf 'Expected a readable, nonempty file for variant %s\n' "$variant" >&2
    exit 1
  fi

  seen_variants[$variant]=1
  variants+=("$variant")
  files+=("$file")
}

if [[ -n ${OIDC_DROP_FILES:-} ]]; then
  if [[ -n ${OIDC_DROP_FILE:-} || -n ${OIDC_DROP_VARIANT:-} ]]; then
    echo 'Use either files or the file and variant inputs' >&2
    exit 1
  fi
  while IFS= read -r entry; do
    [[ -z $entry ]] && continue
    if [[ $entry != *=* ]]; then
      echo 'Expected one variant=path per line in files' >&2
      exit 1
    fi
    add_file "${entry%%=*}" "${entry#*=}"
  done <<< "$OIDC_DROP_FILES"
  if (( ${#files[@]} == 0 )); then
    echo 'Expected at least one variant=path in files' >&2
    exit 1
  fi
else
  add_file "${OIDC_DROP_VARIANT:-}" "${OIDC_DROP_FILE:-}"
fi

if [[ -z ${ACTIONS_ID_TOKEN_REQUEST_URL:-} || -z ${ACTIONS_ID_TOKEN_REQUEST_TOKEN:-} ]]; then
  echo 'The publishing job needs permissions: id-token: write' >&2
  exit 1
fi

mint_token() {
  local answer
  answer="$(curl --disable --silent --show-error --fail --globoff --max-time 30 \
    --get --data-urlencode "audience=$audience" \
    --header "Authorization: Bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
    --url "$ACTIONS_ID_TOKEN_REQUEST_URL")" || return 1
  jq -er '.value | strings | select(test("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$"))' <<< "$answer"
}

upload_request() {
  local body=$1 path=$2 token attempt status
  shift 2

  for attempt in 1 2 3 4; do
    status=
    if token="$(mint_token)"; then
      printf '::add-mask::%s\n' "$token"
      if status="$(curl --disable --silent --show-error --globoff --max-time 930 \
        --output /dev/null --write-out '%{http_code}' \
        --request PUT --url "$endpoint/$variant/$path" \
        --header "Authorization: Bearer $token" \
        --header "X-Content-SHA256: $digest" \
        --header "X-Upload-Size: $size" \
        "$@" --data-binary "@$body")" && [[ $status == 204 ]]; then
        return 0
      fi
    else
      echo 'Could not mint a GitHub OIDC token' >&2
    fi

    printf 'Upload %s failed (attempt %s of 4, HTTP %s)\n' "$path" "$attempt" "${status:-unknown}" >&2
    if [[ $status == 413 || $attempt == 4 ]]; then
      return 1
    fi
    sleep "$((attempt * 15))"
  done
}

publish() (
  variant=$1
  file=$2

  # Hash through stdin so filenames containing backslashes do not escape the digest.
  digest="$(sha256sum < "$file")"
  digest=${digest%% *}
  size="$(stat -Lc '%s' -- "$file")"
  chunks="$(mktemp -d)"
  trap 'rm -rf -- "$chunks"' EXIT

  split -b 67108864 -d -a 6 -- "$file" "$chunks/part-"
  index=0
  for chunk in "$chunks"/part-*; do
    chunk_digest="$(sha256sum < "$chunk")"
    printf 'Uploading %s chunk %s (%s bytes total)\n' "$variant" "$index" "$size"
    upload_request "$chunk" "chunks/$index" --header "X-Chunk-SHA256: ${chunk_digest%% *}"
    index=$((index + 1))
  done

  upload_request /dev/null complete
  printf 'Published %s (%s)\n' "$variant" "$digest"
)

for i in "${!files[@]}"; do
  publish "${variants[i]}" "${files[i]}"
done
