import {
  type KeyboardEvent as ReactKeyboardEvent,
  useCallback,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from "react";
import { useTranslation } from "react-i18next";
import { CommandPaletteDialog } from "./command-palette/CommandPaletteDialog";
import {
  type CommandItem,
  isCommandShortcut,
  OPEN_COMMAND_PALETTE_EVENT,
} from "./command-palette/types";
import {
  filterCommandItems,
  groupCommandItems,
  useCommandItems,
} from "./command-palette/useCommandItems";

export { OPEN_COMMAND_PALETTE_EVENT };

export function CommandPalette() {
  const { i18n, t: translate } = useTranslation();
  const commands = useCommandItems(i18n, translate);

  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);

  const previousFocusRef = useRef<HTMLElement | null>(null);
  const restoreFocusOnCloseRef = useRef(true);

  const titleId = useId();
  const listboxId = useId();

  const closePalette = useCallback((restoreFocus = true) => {
    restoreFocusOnCloseRef.current = restoreFocus;
    setOpen(false);
    setQuery("");
    setActiveIndex(0);
  }, []);

  const openPalette = useCallback(() => {
    if (typeof document !== "undefined") {
      previousFocusRef.current =
        document.activeElement instanceof HTMLElement
          ? document.activeElement
          : null;
    }
    restoreFocusOnCloseRef.current = true;
    setQuery("");
    setActiveIndex(0);
    setOpen(true);
  }, []);

  useEffect(() => {
    const handleKeyDown = (event: KeyboardEvent) => {
      if (isCommandShortcut(event)) {
        event.preventDefault();
        if (open) {
          closePalette(true);
        } else {
          openPalette();
        }
        return;
      }
      if (open && event.key === "Escape") {
        event.preventDefault();
        closePalette(true);
      }
    };

    const handleOpenEvent = () => {
      openPalette();
    };

    window.addEventListener("keydown", handleKeyDown);
    window.addEventListener(OPEN_COMMAND_PALETTE_EVENT, handleOpenEvent);
    return () => {
      window.removeEventListener("keydown", handleKeyDown);
      window.removeEventListener(OPEN_COMMAND_PALETTE_EVENT, handleOpenEvent);
    };
  }, [open, openPalette, closePalette]);

  useEffect(() => {
    if (open) {
      return;
    }
    if (
      restoreFocusOnCloseRef.current &&
      previousFocusRef.current &&
      previousFocusRef.current.isConnected
    ) {
      previousFocusRef.current.focus();
      previousFocusRef.current = null;
    }
  }, [open]);

  const filteredItems = useMemo(
    () => filterCommandItems(commands, query),
    [commands, query]
  );

  const groupedItems = useMemo(
    () => groupCommandItems(filteredItems),
    [filteredItems]
  );

  const safeActiveIndex =
    filteredItems.length === 0
      ? -1
      : Math.min(Math.max(activeIndex, 0), filteredItems.length - 1);
  const activeItem =
    safeActiveIndex >= 0 ? filteredItems[safeActiveIndex] : undefined;

  const executeItem = useCallback(
    (item: CommandItem) => {
      closePalette(item.shouldRestoreFocus ?? true);
      item.onSelect();
    },
    [closePalette]
  );

  const handleQueryChange = useCallback((value: string) => {
    setQuery(value);
    setActiveIndex(0);
  }, []);

  const handleInputKeyDown = (event: ReactKeyboardEvent<HTMLInputElement>) => {
    if (event.key === "ArrowDown") {
      event.preventDefault();
      if (filteredItems.length === 0) return;
      setActiveIndex((prev) => (prev + 1) % filteredItems.length);
      return;
    }
    if (event.key === "ArrowUp") {
      event.preventDefault();
      if (filteredItems.length === 0) return;
      setActiveIndex(
        (prev) => (prev - 1 + filteredItems.length) % filteredItems.length
      );
      return;
    }
    if (event.key === "Enter") {
      if (!activeItem) return;
      event.preventDefault();
      executeItem(activeItem);
    }
  };

  if (!open || typeof document === "undefined") {
    return null;
  }

  return (
    <CommandPaletteDialog
      titleId={titleId}
      listboxId={listboxId}
      query={query}
      groupedItems={groupedItems}
      safeActiveIndex={safeActiveIndex}
      activeItemId={activeItem?.id}
      translate={translate}
      onQueryChange={handleQueryChange}
      onInputKeyDown={handleInputKeyDown}
      onHoverIndex={setActiveIndex}
      onSelectItem={executeItem}
      onClose={closePalette}
    />
  );
}

export default CommandPalette;
