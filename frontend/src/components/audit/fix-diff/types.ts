import type { PatchVerificationOutcome } from "@/shared/api/researchWorkbench";

export interface FixDiffBlockProps {
  remediation?: string | null;
  fixDiff?: string | null;
  filePath?: string | null;
  defaultExpanded?: boolean;
  projectId?: string;
  findingKind?: string;
  findingId?: string;
  taskId?: string | null;
  canVerify?: boolean;
  pocScript?: string | null;
  pocLanguage?: string | null;
  onDownloadPatch?: () => void;
}

export type VerificationMode = "tests" | "dual_proof";

export interface OutcomeStyle {
  dot: string;
  text: string;
  labelKey: string;
  fallback: string;
}

export interface ProofStep {
  labelKey: string;
  labelFallback: string;
  statusKey: string;
  statusFallback: string;
  dot: string;
  text: string;
}

export type OutcomeStyleMap = Record<PatchVerificationOutcome, OutcomeStyle>;
