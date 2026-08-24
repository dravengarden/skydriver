#!/usr/bin/env bash
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"

required=(
    site/index.html
    site/404.html
    site/styles.css
    site/assets/skydriver-mark.png
)

for path in "${required[@]}"; do
    if [[ ! -f $path ]]; then
        printf 'website asset is missing: %s\n' "$path" >&2
        exit 1
    fi
done

for page in site/index.html site/404.html; do
    if ! grep -Fq 'interactive-widget=resizes-content' "$page"; then
        printf '%s: viewport contract is missing\n' "$page" >&2
        exit 1
    fi

    while IFS= read -r reference; do
        target=${reference#*=}
        target=${target#\"}
        target=${target%\"}
        target=${target%%#*}
        [[ -z $target ]] && continue
        case "$target" in
            http://* | https://* | mailto:* | tel:* | data:*) continue ;;
        esac

        candidate="site/$target"
        if [[ ! -e $candidate ]]; then
            printf '%s: broken local reference: %s\n' "$page" "$target" >&2
            exit 1
        fi
    done < <(rg -o '(href|src)="[^"]+"' "$page")
done

if rg -n '<script|javascript:' site >/dev/null; then
    printf 'website must remain zero-JavaScript\n' >&2
    exit 1
fi

printf 'website assets and local references ok\n'
