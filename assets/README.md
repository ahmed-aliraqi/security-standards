# Assets

Diagrams and images used by the documentation.

## Conventions

- **Prefer Mermaid over images.** Diagrams written as ```mermaid fences render on GitHub, diff cleanly, and stay editable. Only use an image when Mermaid genuinely cannot express the diagram.
- **Keep the source.** If you add a `.png` or `.svg`, commit the editable source alongside it (`.excalidraw`, `.drawio`, `.mmd`).
- **Name by subject, not by document** — `trust-boundaries.svg`, not `figure-3.svg`. Documents get renamed; subjects do not.
- **No screenshots of tool output** that will age badly (dashboards, scanner results, vendor UIs).
- **No real data.** Diagrams and screenshots must not contain real hostnames, identifiers, tokens, or personal data. Use `example.com` and obvious placeholders.
- **Light and dark.** SVGs should be legible on both GitHub themes — avoid hard-coded black strokes on transparent backgrounds.

## Example

Mermaid keeps diagrams in the document that needs them:

````markdown
```mermaid
flowchart LR
    U[User] -->|HTTPS| E[Edge / proxy]
    E --> A[Application]
    A --> D[(Database)]

    subgraph Trusted network
        A
        D
    end
```
````

See [templates/threat-model.md](../templates/threat-model.md) for the data-flow diagram this repository expects in a threat model.
