# 3D view of the digital twin

The Resource Graph page has a **2D / 3D** switch (CAP-UXW-006). The 3D view is optional:
the 2D graph, the inventory and the evidence carry the same information, and the 3D view adds
none of its own.

- It shows the same entities (spheres in the 2D view's colours) and relationships
  (depends_on cyan, contains grey, other relations violet) as the current graph query,
  including the type filter and the time machine.
- Placement is a deterministic 3D force layout (`web/src/lib/layout3d.ts`), so the same graph
  lands in the same place every time.
- Drag to rotate, scroll to zoom, click a sphere to select it: the blast-radius panel opens
  and the selection and impacted entities are highlighted, as in 2D.
- three.js is loaded only when the 3D view is opened, in its own chunk; the rest of the
  console never downloads it.
- Slow auto-rotation is off for people who ask for reduced motion. Without WebGL the view
  says so and points to the 2D graph. The canvas carries a text description; it is not a
  substitute for the 2D view or the inventory, which stay the accessible ones.

`web/e2e/graph3d.spec.ts` checks that the 2D view never loads three.js, that the 3D view draws
(the canvas is not blank), that the page passes axe (WCAG 2.2 AA), and that switching back works.
