import { type Dispatch, type SetStateAction, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { api } from "@/shared/api/database";
import { extractApiErrorMessage, normalizeAllowlistInput, type SystemConfigMetadata } from "./helpers";

interface UseEndpointAllowlistParams {
  isAdmin: boolean;
  url: string;
  officialUrl: string;
  envEndpoint: string;
  metadata: SystemConfigMetadata;
  setMetadata: Dispatch<SetStateAction<SystemConfigMetadata>>;
}

export function useEndpointAllowlist({
  isAdmin,
  url,
  officialUrl,
  envEndpoint,
  metadata,
  setMetadata,
}: UseEndpointAllowlistParams) {
  const { t: translate } = useTranslation();
  const [allowlistDialogOpen, setAllowlistDialogOpen] = useState(false);
  const [allowlistInput, setAllowlistInput] = useState("");
  const [allowlistInputError, setAllowlistInputError] = useState<string | null>(null);
  const [savingAllowlist, setSavingAllowlist] = useState(false);

  const uiAllowlist = metadata.allowedEndpoints ?? [];
  const envAllowlist = metadata.envAllowedEndpoints ?? [];
  const isUrlAllowlisted =
    Boolean(url) &&
    (url === officialUrl ||
      url === envEndpoint ||
      uiAllowlist.includes(url) ||
      envAllowlist.includes(url));
  const totalAllowlistCount = uiAllowlist.length + envAllowlist.length;
  const needsQuickAllowlist = isAdmin && Boolean(url) && !isUrlAllowlisted && /^https?:\/\//i.test(url);
  const showAllowlistButton = isAdmin || totalAllowlistCount > 0 || metadata.allowCustomEndpoints === false;

  const openAllowlistDialog = async () => {
    setAllowlistInputError(null);
    setAllowlistDialogOpen(true);
    try {
      const data = await api.getEndpointAllowlist();
      setMetadata(previous => ({
        ...previous,
        allowedEndpoints: data.endpoints,
        envAllowedEndpoints: data.envEndpoints,
        allowCustomEndpoints: data.allowCustomEndpoints,
      }));
    } catch {
      /* Keep last known allowlist metadata if refresh fails. */
    }
  };

  const persistAllowlist = async (nextEndpoints: string[], successMessage: string) => {
    if (!isAdmin || savingAllowlist) return false;
    setSavingAllowlist(true);
    try {
      const data = await api.updateEndpointAllowlist(nextEndpoints);
      setMetadata(previous => ({
        ...previous,
        allowedEndpoints: data.endpoints,
        envAllowedEndpoints: data.envEndpoints,
        allowCustomEndpoints: data.allowCustomEndpoints,
      }));
      toast.success(successMessage);
      return true;
    } catch (error) {
      toast.error(
        translate("system:endpointAllowlistSaveFailed", {
          message: extractApiErrorMessage(error, translate("common:unknownError")),
        }),
      );
      return false;
    } finally {
      setSavingAllowlist(false);
    }
  };

  const handleQuickAddAllowlist = async () => {
    const normalized = normalizeAllowlistInput(url);
    if (!normalized) {
      toast.error(translate("system:endpointAllowlistInvalidUrl"));
      return;
    }
    if (uiAllowlist.includes(normalized) || envAllowlist.includes(normalized)) {
      toast.info(translate("system:alreadyAllowlisted"));
      return;
    }
    await persistAllowlist(
      [...uiAllowlist, normalized],
      translate("system:addedToAllowlist", { url: normalized }),
    );
  };

  const handleAddAllowlistEntry = async () => {
    const normalized = normalizeAllowlistInput(allowlistInput);
    if (!normalized) {
      setAllowlistInputError(translate("system:endpointAllowlistInvalidUrl"));
      return;
    }
    if (uiAllowlist.includes(normalized) || envAllowlist.includes(normalized)) {
      setAllowlistInputError(translate("system:alreadyAllowlisted"));
      return;
    }
    setAllowlistInputError(null);
    const ok = await persistAllowlist(
      [...uiAllowlist, normalized],
      translate("system:endpointAllowlistSaved"),
    );
    if (ok) setAllowlistInput("");
  };

  const handleRemoveAllowlistEntry = async (target: string) => {
    await persistAllowlist(
      uiAllowlist.filter(item => item !== target),
      translate("system:endpointAllowlistSaved"),
    );
  };

  const handleAllowlistInputChange = (value: string) => {
    setAllowlistInput(value);
    setAllowlistInputError(null);
  };

  return {
    allowlistDialogOpen,
    setAllowlistDialogOpen,
    allowlistInput,
    allowlistInputError,
    savingAllowlist,
    uiAllowlist,
    envAllowlist,
    totalAllowlistCount,
    needsQuickAllowlist,
    showAllowlistButton,
    openAllowlistDialog,
    handleQuickAddAllowlist,
    handleAddAllowlistEntry,
    handleRemoveAllowlistEntry,
    handleAllowlistInputChange,
  };
}
