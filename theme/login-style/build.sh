#!/usr/bin/env bash
# Builds the base style of the login theme (AJA-5436, white label). This is the only place that builds it.
# Every image that ships the login theme calls this script.
#
# The login theme derives from the stock theme of the identity server. The stock theme loads its
# component style from a vendor folder, and its class names, paths and ids name the stock theme.
# This script copies that style once, gives every class our own "at-" prefix and writes it into the
# resources of our login theme. The pages then load only files of our own theme.
#
# Usage: build.sh <themes-jar-dir> <output-dir>
#   <themes-jar-dir>  folder with the two theme jars of the server image (lib/lib/main/*themes*.jar)
#   <output-dir>      receives css/base.css, css/assets/ and js/rfc4648.js; copy it over login/resources/
# Needs a JDK (jar) and GNU sed. No network.
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "Usage: build.sh <themes-jar-dir> <output-dir>" >&2
  exit 2
fi
jars="$1"
out="$2"

shopt -s nullglob
vendor_jars=("$jars"/*themes-vendor-*.jar)
theme_jars=()
for jar_file in "$jars"/*themes-[0-9]*.jar; do theme_jars+=("$jar_file"); done
if [[ ${#vendor_jars[@]} -ne 1 || ${#theme_jars[@]} -ne 1 ]]; then
  echo "Expected exactly one vendor theme jar and one theme jar in $jars." >&2
  exit 1
fi

mkdir -p -- "$out"
out="$(cd -- "$out" && pwd -P)"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
(cd "$work" && jar xf "${vendor_jars[0]}" && jar xf "${theme_jars[0]}")

vendor="$(find "$work/theme" -type d -path '*/common/resources/vendor' | head -n 1)"
component_dir="$(find "$vendor" -mindepth 1 -maxdepth 1 -type d -name 'pattern*-v5')"
stock_style="$(find "$work/theme" -path '*.v2/login/resources/css/styles.css')"
if [[ -z "$component_dir" || -z "$stock_style" || ! -f "$vendor/rfc4648/rfc4648.js" ]]; then
  echo "The theme jars do not have the expected layout." >&2
  exit 1
fi

# One rename list for the whole style. The same list renamed the theme templates, scripts and tests.
#   component and utility classes, and their CSS variables:  "<stock>-v5-" -> "at-"
#   modifier classes:                                         "<stock>-m-"  -> "at-m-"
#   the class on the html element:                            ".login-<stock>" -> ".at-html"
#   ids and classes that the theme templates renamed:         "#kc-header-wrapper", "#kc-social-providers",
#                                                             ".kc-feedback-text", ".kc-login-divider"
rename() {
  sed -E \
    -e 's/pf-v5-/at-/g' \
    -e 's/pf-m-/at-m-/g' \
    -e 's/\.login-pf([^A-Za-z0-9_-]|$)/.at-html\1/g' \
    -e 's/#kc-header-wrapper/#at-header-wrapper/g' \
    -e 's/#kc-social-providers/#at-social-providers/g' \
    -e 's/\.kc-feedback-text/.at-feedback-text/g' \
    -e 's/\.kc-login-divider/.at-login-divider/g'
}

mkdir -p "$out/css/assets" "$out/js"
{
  cat "$component_dir/patternfly.min.css"
  printf '\n'
  cat "$component_dir/patternfly-addons.css"
  printf '\n'
  cat "$stock_style"
} | rename > "$out/css/base.css"

# The style loads its fonts and icon font with paths relative to itself. They move next to base.css.
cp -R "$component_dir/assets/fonts" "$out/css/assets/fonts"
mkdir -p "$out/css/assets/pficon"
cp "$component_dir/assets/pficon/pf-v5-pficon.woff2" "$out/css/assets/pficon/at-pficon.woff2"
# The stock style also draws two images of its own folder. The login theme falls back to them by itself.

# The passkey scripts import this module through the import map of template.ftl.
cp "$vendor/rfc4648/rfc4648.js" "$out/js/rfc4648.js"

# The result must not keep a stock class name. A leftover means the rename list is out of date.
if grep -Eq 'pf-v5-|pf-m-|\.login-pf([^A-Za-z0-9_-]|$)' "$out/css/base.css"; then
  echo "base.css still holds a stock class name. Update the rename list." >&2
  exit 1
fi
