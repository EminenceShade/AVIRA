import type { SemanticTone } from "../types/api";

interface StatusTagProps {
  id?: string;
  label: string;
  tone?: SemanticTone;
}

export function StatusTag({ id, label, tone = "neutral" }: StatusTagProps) {
  return (
    <span id={id} className={`status-tag status-${tone}`}>
      {label}
    </span>
  );
}
