import type { ReactNode } from "react";

export const OPEN_COMMAND_PALETTE_EVENT = "shadowlens:open-command-palette";

export type CommandGroupId =
  | "quick"
  | "navigation"
  | "appearance"
  | "preferences";

export interface CommandItem {
  id: string;
  group: CommandGroupId;
  groupLabel: string;
  label: string;
  keywords: string;
  icon: ReactNode;
  hint?: string;
  active?: boolean;
  shouldRestoreFocus?: boolean;
  onSelect: () => void;
}

export interface CommandGroup {
  id: CommandGroupId;
  label: string;
  items: Array<{ item: CommandItem; flatIndex: number }>;
}

export const GROUP_ORDER: readonly CommandGroupId[] = [
  "navigation",
  "quick",
  "appearance",
  "preferences",
];

export function isCommandShortcut(event: KeyboardEvent): boolean {
  return (
    (event.metaKey || event.ctrlKey) &&
    !event.altKey &&
    !event.shiftKey &&
    !event.repeat &&
    event.key.toLowerCase() === "k"
  );
}
