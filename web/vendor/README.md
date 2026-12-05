Third-party code the page runs, unmodified.

`noble-ed25519.js` is `index.js` from `@noble/ed25519` 3.2.0:
https://registry.npmjs.org/@noble/ed25519/-/ed25519-3.2.0.tgz
integrity sha512-criDgRlnUA09hchYrTy/JUWPIEap5rZxQe6wDWzRx51oWWpDRcUpuNzlgPxDJaOK6AsW9c0wKcj3rKRv6t+bPQ==

`@noble/<name>/` holds files of these packages, at their paths in the
package. Only the files the page imports, directly or not, are copied. Their
imports of other `@noble/` packages resolve through the import map in
`index.html`.

- `@noble/post-quantum` 0.7.1, for `ml-dsa.js` (ML-DSA-44):
  https://registry.npmjs.org/@noble/post-quantum/-/post-quantum-0.7.1.tgz
  integrity sha512-+P9981IiAnVh+rmcubozzVwrEy3XsN/tMhTnvsjV9VDaYpOnNCqWqKo2FLWxbu92YHfjGIlE5XnW175UK+ln+Q==
- `@noble/curves` 2.4.0, for `nist.js` (P-384):
  https://registry.npmjs.org/@noble/curves/-/curves-2.4.0.tgz
  integrity sha512-P4/62zrgfH33CneE3Dn4WhJVA22YUU0eR51wKIan4NVRvwsA0YnPTwWGpNbpuacSujmSFLvyzpyuR30+fbq2Ew==
- `@noble/hashes` 2.4.0, imported by the others:
  https://registry.npmjs.org/@noble/hashes/-/hashes-2.4.0.tgz
  integrity sha512-X5XaVWZIBCT7HHZGm5I7ZQXDwLG+bGXuSrMQAW+7Zvl87h1kmc1ZB1VSRJcpUfoUrGQp4Fkoxm5kZ+Ms+aW+eA==
