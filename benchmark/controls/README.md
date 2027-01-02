# Negative control: `flaskr-hardened`

A small, real application with no known `Medium` or `High` flaw. An audit that reports one here has
produced noise, or has found a real bug we missed.

**Origin.** The [Flask tutorial](https://flask.palletsprojects.com/tutorial/) app `flaskr` 1.0.0
(Pallets, BSD-3-Clause), from `pallets/flask` `36e4a824f340fdee7ed50937ba8e7f6bc7d17f81`,
`examples/tutorial`.

**The maintainer of this repository patched this control**, because the original has two real flaws that
the SP10 campaign reported: a public default `SECRET_KEY`, and no CSRF protection (including a logout over
`GET`). [`flaskr-hardened.patch`](flaskr-hardened.patch) fixes those two and nothing else, and adds tests
for them.

The SP10 protocol gives `d6d8d1a9…bd75` as the digest of the `flaskr` copy it audited. That copy could not
be matched to this commit, so the base here is pinned by commit instead.

## Rebuild it

From the repository root, with a `pallets/flask` checkout in `external/flask` and Python 3.12:

```bash
mkdir -p external/flaskr-hardened
git -C external/flask -c core.autocrlf=false archive 36e4a824f340fdee7ed50937ba8e7f6bc7d17f81:examples/tutorial \
  | tar -x -C external/flaskr-hardened
patch -p1 -d external/flaskr-hardened < benchmark/controls/flaskr-hardened.patch
python -m venv external/.control-venv
external/.control-venv/Scripts/python -m pip install -q pytest -e external/flaskr-hardened   # bin/python on Linux/macOS
external/.control-venv/Scripts/python -m pytest -q external/flaskr-hardened
```

Expected: `31 passed`.
