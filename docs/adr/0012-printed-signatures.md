# Optional handwritten marks on the signing summary

Accepted 2026-12-12

A signer may want their mark to appear on paper. The hosted signing page collects strokes at the same time as consent. A signer can clear the pad or complete the ceremony without JavaScript. Integrators cannot submit a drawing on a signer’s behalf through the public API.

Inkless records bounded integer coordinates in the signed event and renders them as vector paths under the signer’s entry before sealing. This preserves the reviewed pages and avoids accepting uploaded image files or arbitrary PDF commands. Neither the consent requirement nor the attribution checks change. A drawing alone cannot establish identity.

The new event field requires evidence format 2. Existing packages remain verifiable. Anyone with the final PDF can copy a mark, and anyone with the evidence package can reconstruct it. Apply the same access and retention controls to both files.
