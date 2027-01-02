import { useTranslation } from "react-i18next";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import type { LLMProvider } from "@/shared/api/llmConfig";
import type { FetchedModelsState } from "./helpers";

interface LlmModelPickerProps {
  currentProvider?: LLMProvider;
  selectedModel: string;
  activeFetched: FetchedModelsState | null;
  activeFetchError: string | null;
  modelFilter: string;
  onModelFilterChange: (value: string) => void;
  filteredFetchedModels: string[];
  activeModelSuggestions: string[];
  onSelectModel: (model: string) => void;
  onClearFetchedModels: () => void;
}

export function LlmModelPicker({
  currentProvider,
  selectedModel,
  activeFetched,
  activeFetchError,
  modelFilter,
  onModelFilterChange,
  filteredFetchedModels,
  activeModelSuggestions,
  onSelectModel,
  onClearFetchedModels,
}: LlmModelPickerProps) {
  const { t: translate } = useTranslation();

  return (
    <>
      {activeFetchError && (
        <p role="alert" className="text-xs text-destructive font-mono break-words">
          {activeFetchError}
        </p>
      )}

      {activeFetched ? (
        <div className="space-y-2 border-t border-border/50 pt-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground font-mono">
            <span>
              {activeFetched.source === "catalog"
                ? translate("system:fetchedModelsCatalogFallback", {
                    message: activeFetched.message,
                    count: activeFetched.models.length,
                  })
                : translate("system:fetchedModelsCount", { count: activeFetched.models.length })}
            </span>
            <button
              type="button"
              onClick={onClearFetchedModels}
              className="text-xs text-muted-foreground hover:text-foreground underline underline-offset-2"
            >
              {translate("system:clearFetchedModels")}
            </button>
          </div>
          {activeFetched.models.length > 8 && (
            <Input
              value={modelFilter}
              onChange={e => onModelFilterChange(e.target.value)}
              aria-label={translate("system:filterFetchedModels")}
              placeholder={translate("system:filterFetchedModels")}
              className="h-8 max-w-xs cyber-input font-mono text-xs"
            />
          )}
          {filteredFetchedModels.length > 0 ? (
            <div className="flex max-h-36 flex-wrap gap-1.5 overflow-y-auto pr-1">
              {filteredFetchedModels.map(model => {
                const selected = (selectedModel || currentProvider?.defaultModel) === model;
                return (
                  <Button
                    key={model}
                    type="button"
                    size="sm"
                    variant="outline"
                    className={`h-7 px-2.5 py-0 font-mono text-xs transition-colors ${
                      selected
                        ? "border-primary/60 bg-primary/15 text-primary hover:bg-primary/20"
                        : "border-border bg-muted/40 text-muted-foreground hover:border-primary/40 hover:text-foreground"
                    }`}
                    onClick={() => onSelectModel(model)}
                  >
                    {model}
                  </Button>
                );
              })}
            </div>
          ) : (
            <p className="text-xs text-muted-foreground">{translate("system:noMatchingModels")}</p>
          )}
        </div>
      ) : (
        currentProvider &&
        currentProvider.models.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            {currentProvider.models.slice(0, 6).map(model => {
              const selected = (selectedModel || currentProvider.defaultModel) === model;
              return (
                <Button
                  key={model}
                  type="button"
                  size="sm"
                  variant="outline"
                  className={`h-7 px-2.5 py-0 font-mono text-xs transition-colors ${
                    selected
                      ? "border-primary/60 bg-primary/15 text-primary hover:bg-primary/20"
                      : "border-border bg-muted/40 text-muted-foreground hover:border-primary/40 hover:text-foreground"
                  }`}
                  onClick={() => onSelectModel(model)}
                >
                  {model}
                </Button>
              );
            })}
          </div>
        )
      )}

      <datalist id="llm-model-suggestions">
        {activeModelSuggestions.map(model => (
          <option key={model} value={model} />
        ))}
      </datalist>
    </>
  );
}
