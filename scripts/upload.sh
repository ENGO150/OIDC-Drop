#!/usr/bin/env bash
set -euo pipefail

export LC_ALL=C

endpoint=${OIDC_DROP_ENDPOINT%/}
file=$OIDC_DROP_FILE
variant=$OIDC_DROP_VARIANT
audience=$OIDC_DROP_AUDIENCE

if [[ ! $endpoint =~ ^https://[^/@?#[:space:]]+(/[^?#[:space:]]*)?$ ]]; then
  echo 'endpoint must be an HTTPS upload base URL without credentials, a query, or a fragment' >&2
  exit 1
fi

if [[ ! $variant =~ ^[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$ ]]; then
  echo 'variant must use 1–128 ASCII letters, digits, dots, underscores or hyphens and cannot start with a dot' >&2
  exit 1
fi

if [[ ! -f $file || ! -r $file || ! -s $file ]]; then
  echo 'file must be a readable, nonempty regular file' >&2
  exit 1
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
