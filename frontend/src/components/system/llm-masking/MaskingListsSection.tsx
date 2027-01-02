import { Lock } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { Checkbox } from "@/components/ui/checkbox";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import type { MaskingConfig } from "@/shared/api/llmConfig";
import { arraysEqual, parseEntryList } from "./helpers";

interface MaskingListsSectionProps {
  words: string[];
  allow: string[];
  wordsAnyCase: boolean;
  wordsWhole: boolean;
  controlsDisabled: boolean;
  isForced: boolean;
  onPatchConfig: (patch: Partial<MaskingConfig>) => void;
}

export function MaskingListsSection({
  words,
  allow,
  wordsAnyCase,
  wordsWhole,
  controlsDisabled,
  isForced,
  onPatchConfig,
}: MaskingListsSectionProps) {
  const { t: translate } = useTranslation();

  const [wordsDraft, setWordsDraft] = useState(() => words.join(", "));
  const [allowDraft, setAllowDraft] = useState(() => allow.join(", "));
  const lastEmittedWords = useRef<string[]>(words);
  const lastEmittedAllow = useRef<string[]>(allow);

  useEffect(() => {
    if (!arraysEqual(words, lastEmittedWords.current)) {
      lastEmittedWords.current = words;
      setWordsDraft(words.join(", "));
    }
  }, [words]);

  useEffect(() => {
    if (!arraysEqual(allow, lastEmittedAllow.current)) {
      lastEmittedAllow.current = allow;
      setAllowDraft(allow.join(", "));
    }
  }, [allow]);

  function handleWordsChange(draft: string) {
    setWordsDraft(draft);
    const parsed = parseEntryList(draft);
    if (!arraysEqual(parsed, lastEmittedWords.current)) {
      lastEmittedWords.current = parsed;
      onPatchConfig({ words: parsed });
    }
  }

  function handleAllowChange(draft: string) {
    setAllowDraft(draft);
    const parsed = parseEntryList(draft);
    if (!arraysEqual(parsed, lastEmittedAllow.current)) {
      lastEmittedAllow.current = parsed;
      onPatchConfig({ allow: parsed });
    }
  }

  return (
    <div className="py-6 grid grid-cols-1 lg:grid-cols-2 gap-8">
      <div className="space-y-3">
        <Label htmlFor="masking-words" className="text-xs font-bold uppercase text-muted-foreground">
          {translate("system:maskingWordsLabel")}
        </Label>
        <Textarea
          id="masking-words"
          rows={3}
          value={wordsDraft}
          disabled={controlsDisabled}
          placeholder={translate("system:maskingWordsPlaceholder")}
          onChange={event => handleWordsChange(event.target.value)}
          className="cyber-input font-mono text-xs"
        />
        <p className="text-xs text-muted-foreground">{translate("system:maskingWordsHelp")}</p>
        <div className="flex flex-wrap gap-6 pt-2">
          <div className="flex items-center gap-2">
            <Checkbox
              id="masking-words-any-case"
              checked={wordsAnyCase}
              disabled={controlsDisabled}
              onCheckedChange={checked => onPatchConfig({ wordsAnyCase: checked === true })}
            />
            <Label
              htmlFor="masking-words-any-case"
              className="text-xs font-normal text-foreground cursor-pointer"
            >
              {translate("system:maskingWordsAnyCase")}
            </Label>
          </div>
          <div className="flex items-center gap-2">
            <Checkbox
              id="masking-words-whole"
              checked={wordsWhole}
              disabled={controlsDisabled}
              onCheckedChange={checked => onPatchConfig({ wordsWhole: checked === true })}
            />
            <Label
              htmlFor="masking-words-whole"
              className="text-xs font-normal text-foreground cursor-pointer"
            >
              {translate("system:maskingWordsWhole")}
            </Label>
          </div>
        </div>
      </div>

      <div className="space-y-3">
        <Label htmlFor="masking-allow" className="text-xs font-bold uppercase text-muted-foreground">
          {translate("system:maskingAllowLabel")}
        </Label>
        <Textarea
          id="masking-allow"
          rows={3}
          value={allowDraft}
          disabled={controlsDisabled}
          placeholder={translate("system:maskingAllowPlaceholder")}
          onChange={event => handleAllowChange(event.target.value)}
          className="cyber-input font-mono text-xs"
        />
        <p className="text-xs text-muted-foreground">{translate("system:maskingAllowHelp")}</p>
        {isForced && (
          <p role="note" className="text-xs text-warning flex items-start gap-1.5 pt-1">
            <Lock className="h-3.5 w-3.5 shrink-0 mt-0.5" />
            <span>{translate("system:maskingAllowForcedNote")}</span>
          </p>
        )}
      </div>
    </div>
  );
}
