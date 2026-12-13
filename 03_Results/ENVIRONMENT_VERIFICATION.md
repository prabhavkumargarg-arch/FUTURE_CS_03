# Environment Verification - Why a Self-Built API Lab Was Used

This file exists so the design decisions in this report are **demonstrated**, not just
asserted. It captures real, timestamped command output proving that the sandboxed
environment this project was built in cannot reach public APIs directly.

```
$ curl -sv --max-time 8 https://jsonplaceholder.typicode.com/posts/1
* Establish HTTP proxy tunnel to jsonplaceholder.typicode.com:443
< HTTP/1.1 403 Forbidden (agent proxy: no rule or network setting allows this host)

$ curl -sv --max-time 8 https://demo.testfire.net
* Establish HTTP proxy tunnel to demo.testfire.net:443
< HTTP/1.1 403 Forbidden (agent proxy: no rule or network setting allows this host)
```

Captured: Thu 10 Dec 2026, 12:27 IST. The sandbox's outbound network proxy explicitly
refuses connections to arbitrary public hosts - not a timeout or a one-off failure, but a
deliberate rule ("no rule or network setting allows this host"). This is consistent with
earlier, separate attempts made while building this task, where both `curl` and `WebFetch`
against `jsonplaceholder.typicode.com` and `reqres.in` were blocked or returned only a
summarized page description with no raw HTTP response headers - never the actual header
data needed for a security finding.

## What this means for this report

- **Sections 1-7 (the main analysis)** use a self-built local API lab, **ShopNest**
  (`01_Lab_API/shopnest_api.py`), run in both a deliberately vulnerable mode and a fixed
  "secure" mode. Every one of the 9 findings there is backed by an automated test that
  actually ran against a real, locally running server, with full raw request/response logs
  in `03_Results/raw_http_vulnerable.md` and `raw_http_secure.md`.
- **Appendix A (the public API spot-check)** is explicitly supplementary, not the primary
  analysis, precisely because it could not be produced by an automated tool run from this
  sandbox. The two screenshots in `04_Evidence/10_public_api_jsonplaceholder_headers.png`
  and `11_public_api_reqres_headers.png` were **manually captured by the project owner
  (Prabhav Kumar Garg) in their own browser's DevTools**, at my explicit request, after I
  confirmed I could not reach those APIs myself. They are not AI-generated or simulated
  images - they are real screenshots of real DevTools panels - but they were not
  independently produced or verified end-to-end by an automated process the way the
  ShopNest lab findings were. If asked to reproduce Appendix A, you will need to retake
  these two screenshots yourself, following the steps in `METHODOLOGY.md`.
