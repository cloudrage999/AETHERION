// Optional 3D view of the digital twin (CAP-UXW-006). Loaded on demand, so the 2D graph and
// everything else never pay for three.js. It shows the same entities and relationships as the
// 2D graph, with the same colours and the same selection and blast-radius highlight; the 2D
// view stays the accessible, complete one.
import { useEffect, useMemo, useRef, useState } from "react";
import * as THREE from "three";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";
import { entityStyle } from "@/lib/entityStyle";
import { layout3d } from "@/lib/layout3d";
import type { Graph } from "@/lib/types";

interface Props {
  graph: Graph;
  selected: string | null;
  impacted: Set<string> | null;
  onSelect: (id: string | null) => void;
}

const edgeColor = (t: string) => (t === "depends_on" ? 0x22d3ee : t === "contains" ? 0x6b7794 : 0xa78bfa);

function webglAvailable(): boolean {
  try {
    const c = document.createElement("canvas");
    return !!(c.getContext("webgl2") || c.getContext("webgl"));
  } catch {
    return false;
  }
}

export default function Graph3D({ graph, selected, impacted, onSelect }: Props) {
  const host = useRef<HTMLDivElement>(null);
  const meshes = useRef(new Map<string, THREE.Mesh>());
  const [supported] = useState(webglAvailable);
  const pos = useMemo(() => layout3d(graph.nodes, graph.edges), [graph]);
  const selectRef = useRef(onSelect);
  selectRef.current = onSelect;

  useEffect(() => {
    const el = host.current;
    if (!el || !supported) return;
    const w = el.clientWidth || 800, h = el.clientHeight || 600;
    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, preserveDrawingBuffer: true });
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    renderer.setSize(w, h);
    el.appendChild(renderer.domElement);
    renderer.domElement.setAttribute("aria-hidden", "true");
    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0x05070d, 0.0018);
    const camera = new THREE.PerspectiveCamera(55, w / h, 1, 5000);
    let extent = 60;
    pos.forEach((p) => { extent = Math.max(extent, Math.abs(p.x), Math.abs(p.y), Math.abs(p.z)); });
    camera.position.set(0, extent * 0.4, extent * 2.4);
    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.autoRotate = !window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    controls.autoRotateSpeed = 0.35;
    scene.add(new THREE.AmbientLight(0xffffff, 0.55));
    const key = new THREE.DirectionalLight(0xffffff, 1.1);
    key.position.set(1, 1.5, 1);
    scene.add(key);

    const geo = new THREE.SphereGeometry(3.2, 20, 14);
    meshes.current.clear();
    for (const n of graph.nodes) {
      const p = pos.get(n.id);
      if (!p) continue;
      const color = new THREE.Color(entityStyle(n.type).color);
      const mat = new THREE.MeshStandardMaterial({ color, emissive: color, emissiveIntensity: 0.25, roughness: 0.45, metalness: 0.1, transparent: true });
      const m = new THREE.Mesh(geo, mat);
      m.position.set(p.x, p.y, p.z);
      m.userData = { id: n.id };
      scene.add(m);
      meshes.current.set(n.id, m);
    }
    const lineGroups = new Map<number, number[]>();
    for (const e of graph.edges) {
      const a = pos.get(e.src), b = pos.get(e.dst);
      if (!a || !b) continue;
      const c = edgeColor(e.type);
      const arr = lineGroups.get(c) ?? [];
      arr.push(a.x, a.y, a.z, b.x, b.y, b.z);
      lineGroups.set(c, arr);
    }
    lineGroups.forEach((arr, c) => {
      const g = new THREE.BufferGeometry();
      g.setAttribute("position", new THREE.Float32BufferAttribute(arr, 3));
      scene.add(new THREE.LineSegments(g, new THREE.LineBasicMaterial({ color: c, transparent: true, opacity: c === 0x6b7794 ? 0.35 : 0.7 })));
    });

    const ray = new THREE.Raycaster();
    const ptr = new THREE.Vector2();
    let down = { x: 0, y: 0 };
    const onDown = (ev: PointerEvent) => { down = { x: ev.clientX, y: ev.clientY }; };
    const onUp = (ev: PointerEvent) => {
      if (Math.hypot(ev.clientX - down.x, ev.clientY - down.y) > 4) return; // a drag, not a click
      const r = renderer.domElement.getBoundingClientRect();
      ptr.set(((ev.clientX - r.left) / r.width) * 2 - 1, -((ev.clientY - r.top) / r.height) * 2 + 1);
      ray.setFromCamera(ptr, camera);
      const hit = ray.intersectObjects([...meshes.current.values()])[0];
      selectRef.current(hit ? (hit.object.userData.id as string) : null);
    };
    renderer.domElement.addEventListener("pointerdown", onDown);
    renderer.domElement.addEventListener("pointerup", onUp);
    const onResize = () => {
      const W = el.clientWidth, H = el.clientHeight;
      if (!W || !H) return;
      camera.aspect = W / H;
      camera.updateProjectionMatrix();
      renderer.setSize(W, H);
    };
    const ro = new ResizeObserver(onResize);
    ro.observe(el);
    let raf = 0;
    const tick = () => {
      controls.update();
      renderer.render(scene, camera);
      raf = requestAnimationFrame(tick);
    };
    tick();
    return () => {
      cancelAnimationFrame(raf);
      ro.disconnect();
      renderer.domElement.removeEventListener("pointerdown", onDown);
      renderer.domElement.removeEventListener("pointerup", onUp);
      controls.dispose();
      scene.traverse((o) => {
        if (o instanceof THREE.Mesh || o instanceof THREE.LineSegments) {
          o.geometry.dispose();
          (Array.isArray(o.material) ? o.material : [o.material]).forEach((m) => m.dispose());
        }
      });
      renderer.dispose();
      renderer.domElement.remove();
    };
  }, [graph, pos, supported]);

  // Highlight the selection and its blast radius without rebuilding the scene.
  useEffect(() => {
    meshes.current.forEach((m, id) => {
      const mat = m.material as THREE.MeshStandardMaterial;
      const dim = !!selected && id !== selected && !(impacted?.has(id) ?? false);
      mat.opacity = dim ? 0.18 : 1;
      mat.emissiveIntensity = id === selected ? 0.9 : impacted?.has(id) ? 0.6 : 0.25;
      m.scale.setScalar(id === selected ? 1.8 : impacted?.has(id) ? 1.3 : 1);
    });
  }, [selected, impacted, graph]);

  if (!supported) {
    return <div className="grid h-full place-items-center p-6 text-center text-[13px] text-ink-400">This browser has no WebGL, so the 3D view is unavailable. The 2D graph shows the same entities and relationships.</div>;
  }
  return (
    <div ref={host} className="h-full w-full" data-testid="graph-3d" role="img"
      aria-label={`3D view of ${graph.nodes.length} entities and ${graph.edges.length} relationships. Drag to rotate, scroll to zoom, click a sphere to select it. The 2D view lists the same data.`} />
  );
}
