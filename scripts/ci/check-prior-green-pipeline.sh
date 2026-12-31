#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-or-later
# Tag-pipeline exact-commit short-circuit check.
#
# When running on a Git tag (`CI_COMMIT_TAG` non-empty) for commit hash H
# (`CI_COMMIT_SHA`), inspects ONLY the single most recent prior pipeline for H
# (`id < CI_PIPELINE_ID`, sorted by `id` descending, index `[0]`; any 3rd or
# older pipeline for H is strictly ignored).
#
# Exit 0 (and optionally writes the prior pipeline ID to `$1`) if and only if:
#   - `CI_COMMIT_TAG` is set, AND
#   - the single most recent prior pipeline for exact commit H has status == "success".
#
# Exit 1 in all other cases (non-tag pipeline, no prior pipeline for H, prior
# pipeline failed/canceled/running, or API unavailable) so CI fails open and
# runs the full verification suite ("benefit of the doubt").
set -euo pipefail

OUT_FILE="${1:-}"

if [[ -z "${CI_COMMIT_TAG:-}" ]]; then
    echo "[tag-skip] Non-tag pipeline; full verify required."
    exit 1
fi

if [[ -z "${CI_API_V4_URL:-}" || -z "${CI_PROJECT_ID:-}" || -z "${CI_COMMIT_SHA:-}" || -z "${CI_PIPELINE_ID:-}" ]]; then
    echo "[tag-skip] Missing GitLab CI API variables; failing open to full verify."
    exit 1
fi

API_URL="${CI_API_V4_URL}/projects/${CI_PROJECT_ID}/pipelines?sha=${CI_COMMIT_SHA}&order_by=id&sort=desc&per_page=20"
RESP_FILE="$(mktemp)"
trap 'rm -f "${RESP_FILE}"' EXIT

fetch_pipelines() {
    local header_name="$1"
    local token="$2"
    local code
    code="$(curl --silent --show-error --max-time 15 \
        --output "${RESP_FILE}" \
        --write-out '%{http_code}' \
        --header "${header_name}: ${token}" \
        "${API_URL}" || echo "000")"
    [[ "${code}" == "200" ]]
}

FETCHED=0
if [[ -n "${GITOPS_TOKEN:-}" ]] && fetch_pipelines "PRIVATE-TOKEN" "${GITOPS_TOKEN}"; then
    FETCHED=1
elif [[ -n "${CI_JOB_TOKEN:-}" ]] && fetch_pipelines "JOB-TOKEN" "${CI_JOB_TOKEN}"; then
    FETCHED=1
fi

if [[ "${FETCHED}" -ne 1 ]]; then
    echo "[tag-skip] Could not query GitLab pipelines API for ${CI_COMMIT_SHA}; failing open to full verify."
    exit 1
fi

# Compare ONLY the current pipeline against the single most recent prior pipeline
# for exact commit hash H (strictly ignoring any 3rd/older pipeline).
PRIOR_JSON="$(jq -c --argjson cur "${CI_PIPELINE_ID}" \
    '[.[] | select(.id < $cur)] | sort_by(.id) | reverse | .[0] // empty' \
    "${RESP_FILE}" 2>/dev/null || true)"

if [[ -z "${PRIOR_JSON}" ]]; then
    echo "[tag-skip] No prior pipeline found for commit ${CI_COMMIT_SHA}; running full verify."
    exit 1
fi

PRIOR_ID="$(jq -r '.id' <<< "${PRIOR_JSON}")"
PRIOR_STATUS="$(jq -r '.status' <<< "${PRIOR_JSON}")"
PRIOR_REF="$(jq -r '.ref // "unknown"' <<< "${PRIOR_JSON}")"
PRIOR_URL="$(jq -r '.web_url // ""' <<< "${PRIOR_JSON}")"

echo "[tag-skip] Commit ${CI_COMMIT_SHA} (tag ${CI_COMMIT_TAG}, current pipeline #${CI_PIPELINE_ID}): most recent prior pipeline is #${PRIOR_ID} (ref=${PRIOR_REF}, status=${PRIOR_STATUS}) ${PRIOR_URL}"

if [[ "${PRIOR_STATUS}" == "success" ]]; then
    if [[ -n "${OUT_FILE}" ]]; then
        mkdir -p "$(dirname "${OUT_FILE}")"
        printf '%s\n' "${PRIOR_ID}" > "${OUT_FILE}"
    fi
    echo "[tag-skip] MATCH: Prior pipeline #${PRIOR_ID} for exact commit ${CI_COMMIT_SHA} succeeded; skipping duplicate verify."
    exit 0
fi

echo "[tag-skip] Prior pipeline #${PRIOR_ID} status is '${PRIOR_STATUS}' (not 'success'); running full verify."
exit 1
