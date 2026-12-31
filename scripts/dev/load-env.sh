#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-or-later
# Stream-loads Mycelium build environment defaults into the current shell:
#   1. Uses `${REPO_ROOT}/.env` when present (local untracked override).
#   2. Otherwise decrypts `${REPO_ROOT}/.env.sops` strictly in RAM via `sops`
#      when `SOPS_AGE_KEY` or `SOPS_AGE_KEY_FILE` (or default XDG keys.txt) exists.
#   3. Never writes decrypted secrets to disk, never overwrites already-set
#      environment variables, and returns 0 cleanly on public OSS clones without keys.

case "$-" in
    *x*) _myc_restore_x=1; set +x ;;
    *) _myc_restore_x=0 ;;
esac

_myc_repo_root=""
if [ -n "${REPO_ROOT:-}" ] && [ -d "${REPO_ROOT}" ]; then
    _myc_repo_root="${REPO_ROOT}"
elif [ -f "./.env" ] || [ -f "./.env.sops" ] || [ -f "./.sops.yaml" ]; then
    _myc_repo_root="$(pwd)"
elif [ -n "${CI_PROJECT_DIR:-}" ] && [ -d "${CI_PROJECT_DIR}" ]; then
    _myc_repo_root="${CI_PROJECT_DIR}"
elif command -v git >/dev/null 2>&1 && git rev-parse --show-toplevel >/dev/null 2>&1; then
    _myc_repo_root="$(git rev-parse --show-toplevel)"
else
    _myc_repo_root="$(pwd)"
fi

_myc_age_file="${SOPS_AGE_KEY_FILE:-${XDG_CONFIG_HOME:-${HOME:-}/.config}/sops/age/keys.txt}"
_myc_has_key=0
if [ -n "${SOPS_AGE_KEY:-}" ]; then
    _myc_has_key=1
elif [ -n "${_myc_age_file}" ] && [ -r "${_myc_age_file}" ]; then
    _myc_has_key=1
fi

_myc_dotenv_payload=""
if [ -f "${_myc_repo_root}/.env" ]; then
    _myc_dotenv_payload="$(cat "${_myc_repo_root}/.env")"
elif [ -f "${_myc_repo_root}/.env.sops" ] && [ "${_myc_has_key}" -eq 1 ] && command -v sops >/dev/null 2>&1; then
    if ! _myc_dotenv_payload="$(sops --decrypt --input-type dotenv --output-type dotenv "${_myc_repo_root}/.env.sops" 2>/dev/null)"; then
        _myc_dotenv_payload=""
    fi
fi

if [ -n "${_myc_dotenv_payload}" ]; then
    _myc_cr="$(printf '\r')"
    while IFS= read -r _myc_line || [ -n "${_myc_line}" ]; do
        _myc_line="${_myc_line%"${_myc_cr}"}"
        _myc_trimmed="${_myc_line#"${_myc_line%%[![:space:]]*}"}"
        case "${_myc_trimmed}" in
            ''|'#'*) continue ;;
            'export '*)
                _myc_trimmed="${_myc_trimmed#export }"
                _myc_trimmed="${_myc_trimmed#"${_myc_trimmed%%[![:space:]]*}"}"
                ;;
        esac
        case "${_myc_trimmed}" in
            *=*) ;;
            *) continue ;;
        esac
        _myc_key="${_myc_trimmed%%=*}"
        _myc_val="${_myc_trimmed#*=}"
        case "${_myc_key}" in
            ''|[0-9]*|*[!A-Za-z0-9_]*) continue ;;
        esac
        case "${_myc_val}" in
            \"*\")
                _myc_val="${_myc_val#\"}"
                _myc_val="${_myc_val%\"}"
                ;;
            \'*\')
                _myc_val="${_myc_val#\'}"
                _myc_val="${_myc_val%\'}"
                ;;
        esac
        eval "_myc_already_set=\${${_myc_key}+set}"
        if [ -z "${_myc_already_set}" ]; then
            export "${_myc_key}=${_myc_val}"
        fi
    done <<EOF
${_myc_dotenv_payload}
EOF
fi

_myc_should_x="${_myc_restore_x}"
unset _myc_restore_x _myc_repo_root _myc_age_file _myc_has_key _myc_dotenv_payload \
    _myc_cr _myc_line _myc_trimmed _myc_key _myc_val _myc_already_set

if [ "${_myc_should_x}" -eq 1 ]; then
    unset _myc_should_x
    set -x
else
    unset _myc_should_x
fi
