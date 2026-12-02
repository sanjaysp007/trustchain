# TrustChain — Digital authenticity lab

Final-year cybersecurity research prototype. Responsive HTML/CSS/JavaScript frontend, browser-based ONNX image inference, deterministic PDF reporting, and a Netlify Functions + Blobs certificate registry.

## Run locally

From this folder, `python -m http.server 8080 --directory public` then open `http://localhost:8080`. This is browser-local mode: reports are stored only in localStorage; a LOCAL- ID is not a trusted shared certificate. For model inference, internet access and a modern browser are required (the initial quantized model is approximately 87 MB). Disable the neural checkbox to use forensic indicators only. If inference fails, the UI reports N/A, never a fabricated score.

## Deploy on Netlify with shared certificates

1. Create a new GitHub repository named `trustchain` (do not use an unrelated repository).
2. Upload all files in this folder, including `netlify.toml`, `package.json`, `public/`, and `netlify/functions/`. The `.netlify/` directory and secrets must never be committed.
3. In Netlify, import that Git repository into a new project or link your existing TrustChain project to the repository. The config sets the publish directory to `public` and the functions directory to `netlify/functions`. Let Netlify install npm dependencies and deploy.
4. Open the site over HTTPS. Confirm the top-right status says Shared registry online; test with an image/URL, consent to storing results, issue and download a PDF. Open another browser and use the `TC-...` ID to verify the record; upload the original PDF to confirm exact SHA-256 match. A modified PDF must show mismatch.

For full local server emulation, install Node.js 22+, run `npm install` and `npx netlify-cli dev`. Run `npm test` for core tests. Netlify Drop of `public/` alone works in browser-only mode, not with a shared certificate registry. Netlify Blobs uses the deploy-scoped store outside production and a site-scoped strong-consistency store in production. Separate hosting sites will have separate registries unless configured to call a common backend. Do not assume IDs transfer between deployments on different sites.

## Methodology and limitations

- AI-generated vs real: pretrained CapCheck/ONNX Community ViT binary classifier via Transformers.js. Model confidence is not a pixel-area fraction, nor a guarantee of provenance. The first download may be slow or fail. https://huggingface.co/onnx-community/ai-image-detection-ONNX (Apache-2.0 model; see original model card for dataset limitations).
- Edited/fabricated: weak metadata strings and JPEG recompression residual block variation. Marks are heuristic; they do not measure an edited-area percentage. Fabrication remains unverified without independent provenance or a qualified examiner. No video/audio deepfake detector is included.
- URL: fixed structural flags. Does not visit a URL, check live reputation, determine whether page content was AI-generated, or guarantee safety. Query values and credentials are omitted from normal report output. Do not enter confidential paths or secrets. No SSRF: submitted URLs are not fetched.
- Correlation: maximum available indicator, not a learned fusion algorithm or calibrated probability.
- PDF certificate: a server-generated UUID, recorded report, and SHA-256 digest of the exact PDF bytes. The shared registry only certifies that the report was registered, not its truth. Analysis is computed by the client and therefore could be fabricated by a caller; no institutional issuer authentication or third-party certificate validation is provided. A report ID alone checks registration; a PDF upload checks the exact document. A missing ID is unknown, not proof of fraud. Local records are editable by the browser owner.
- Public reports are accessible to anyone with the ID; consent is requested before registration. Image bytes stay in the browser. The shared registry is write-once per ID, rate limited, but not a blockchain; a privileged site administrator can alter storage. Blockchain anchoring is future work. For production, implement authenticated issuance and retention/deletion policy, server-side validated inference and trusted-source reputation services, and independent signed evidence anchoring. Restrict storage abuse and evaluate detector accuracy on representative datasets before real forensic use.

## Tests

`npm test` covers URL scoring/redaction, metadata signals, deterministic PDF generation, hash tampering and correlation. The hosted backend and model inference require a live deployment and model download, respectively.

### v1.1
Single-thread WASM, lightweight distilled classifier with fallback, explicit inconclusive verdict, registry read-back verification including legacy void return, and clearly marked local PDF fallback. Scores remain uncalibrated and model accuracy has not been independently benchmarked.
