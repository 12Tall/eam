# Third-party notices

The repository's MIT license covers the WDGA EAM project code. Third-party
components retain their own licenses; the project license does not replace them.

## Vendored browser library: htmx 2.0.4

- File: `server/eam_server/static/htmx.min.js`
- Upstream: <https://github.com/bigskysoftware/htmx/tree/v2.0.4>
- License: Zero-Clause BSD (SPDX: `0BSD`)
- License source: <https://github.com/bigskysoftware/htmx/blob/v2.0.4/LICENSE>

The upstream license text is reproduced below:

```text
Zero-Clause BSD
=============

Permission to use, copy, modify, and/or distribute this software for
any purpose with or without fee is hereby granted.

THE SOFTWARE IS PROVIDED “AS IS” AND THE AUTHOR DISCLAIMS ALL
WARRANTIES WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES
OF MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE
FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY
DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN
AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT
OF OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

## Package and image dependencies

Go dependencies are recorded in `agent/go.mod` and `agent/go.sum`; Python
dependencies are recorded in `server/pyproject.toml` and `server/uv.lock`.
Container images and build tools also retain their own licenses. This notice is
not a complete bill of materials for binaries or container images; review the
applicable dependency notices before distributing those artifacts.
