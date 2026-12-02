# Academic presentation

The English presentation is an independent account of the defensive educational project. The historical ten-slide presentation remains under its prior source-protection record.

- [Editable PowerPoint](defensive-rootkit-lab.pptx)
- [Slide sources](slides.md) and [structured exhibit inputs](slide-data.json)
- [Turkish speaker notes](speaker-notes-tr.md)
- [Presentation sources and reference map](references.md)

Run the local builder with the bundled Artifact Tool and a directory for previews. Set `RUNTIME_NODE_MODULES` to the approved workspace bundle's Node packages directory. The builder reads the committed sanitized evidence. It does not rerun the holdout or Ghidra.

```text
node education/presentation/build.mjs build/part11/slides
```

