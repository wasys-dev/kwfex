#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# The hosted Ubuntu runner includes Chrome. Only fetch the JS driver.
set -euo pipefail
browser=$(command -v google-chrome)
"$browser" --version | tee results/chrome.txt
echo "WINE_CHROME=$browser" >>"$GITHUB_ENV"
archive=$RUNNER_TEMP/playwright-core.tgz
curl --fail --silent --show-error --location --retry 2 --max-time 45 \
  https://registry.npmjs.org/playwright-core/-/playwright-core-1.58.2.tgz -o "$archive"
test "$(openssl dgst -sha512 -binary "$archive" | openssl base64 -A)" = 'yZkEtftgwS8CsfYo7nm0KE8jsvm6i/PTgVtB8DL726wNf6H2IMsDuxCpJj59KDaxCtSnrWan2AeDqM7JBaultg=='
mkdir -p node_modules/playwright-core
tar -xzf "$archive" --strip-components=1 -C node_modules/playwright-core
