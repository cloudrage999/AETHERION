import { Box, Cloud, Container, Cpu, Database, Layers, MessageSquare, Server, Zap, type LucideIcon } from "lucide-react";

const styles: [RegExp, { icon: LucideIcon; color: string }][] = [
  [/cluster/, { icon: Layers, color: "#a78bfa" }],
  [/namespace/, { icon: Cloud, color: "#818cf8" }],
  [/deployment|service|workload|pod/, { icon: Container, color: "#22d3ee" }],
  [/host|node|vm/, { icon: Server, color: "#94a3b8" }],
  [/postgres|database|schema|db/, { icon: Database, color: "#34d399" }],
  [/cache|redis/, { icon: Zap, color: "#f472b6" }],
  [/topic|queue|stream/, { icon: MessageSquare, color: "#fbbf24" }],
  [/index|table/, { icon: Cpu, color: "#60a5fa" }],
];

export function entityStyle(type: string): { icon: LucideIcon; color: string } {
  for (const [re, s] of styles) if (re.test(type)) return s;
  return { icon: Box, color: "#98a2bb" };
}
