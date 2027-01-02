import { useEffect, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { clearKnownHosts, deleteSSHKey, generateSSHKey, getSSHKey, testSSHKey } from "@/shared/api/sshKeys";
import type { SshKeyState } from "./helpers";

function getErrorDetail(error: unknown): string | undefined {
  if (!error || typeof error !== "object") return undefined;
  const detail = (error as { response?: { data?: { detail?: unknown } } }).response?.data?.detail;
  return typeof detail === "string" && detail ? detail : undefined;
}

export function useSshKeyState() {
  const { t: translate } = useTranslation();
  const [sshKey, setSSHKey] = useState<SshKeyState>({ has_key: false });
  const [generatingKey, setGeneratingKey] = useState(false);
  const [deletingKey, setDeletingKey] = useState(false);
  const [clearingKnownHosts, setClearingKnownHosts] = useState(false);
  const [testingKey, setTestingKey] = useState(false);
  const [testRepoUrl, setTestRepoUrl] = useState("");
  const [showDeleteKeyDialog, setShowDeleteKeyDialog] = useState(false);

  const loadSSHKey = async () => {
    try {
      const data = await getSSHKey();
      setSSHKey(data);
    } catch (error) {
      console.error("Failed to load SSH key:", error);
    }
  };

  useEffect(() => {
    void loadSSHKey();
  }, []);

  const handleGenerateSSHKey = async () => {
    try {
      setGeneratingKey(true);
      const data = await generateSSHKey();
      setSSHKey({ has_key: true, public_key: data.public_key, fingerprint: data.fingerprint });
      toast.success(data.message);
    } catch (error) {
      console.error("Failed to generate SSH key:", error);
      toast.error(getErrorDetail(error) || translate("system:couldNotGenerateSshKey"));
    } finally {
      setGeneratingKey(false);
    }
  };

  const handleDeleteSSHKey = async () => {
    try {
      setDeletingKey(true);
      await deleteSSHKey();
      setSSHKey({ has_key: false });
      toast.success(translate("system:sshKeyDeleted"));
      setShowDeleteKeyDialog(false);
    } catch (error) {
      console.error("Failed to delete SSH key:", error);
      toast.error(getErrorDetail(error) || translate("system:couldNotDeleteSshKey"));
    } finally {
      setDeletingKey(false);
    }
  };

  const handleTestSSHKey = async () => {
    if (!testRepoUrl) {
      toast.error(translate("system:enterARepositoryUrl"));
      return;
    }
    try {
      setTestingKey(true);
      const result = await testSSHKey(testRepoUrl);
      if (result.success) {
        toast.success(translate("system:sshConnectionSuccessful"));
        if (result.output) {
          console.log("SSH测试输出:", result.output);
        }
      } else {
        toast.error(result.message || translate("system:sshConnectionFailed"), {
          description: result.output ? translate("system:details", { value1: result.output.substring(0, 100) }) : undefined,
          duration: 5000,
        });
        if (result.output) {
          console.error("SSH test failed:", result.output);
        }
      }
    } catch (error) {
      console.error("Failed to test SSH key:", error);
      toast.error(getErrorDetail(error) || translate("system:couldNotTestSshKey"));
    } finally {
      setTestingKey(false);
    }
  };

  const handleClearKnownHosts = async () => {
    try {
      setClearingKnownHosts(true);
      const result = await clearKnownHosts();
      if (result.success) {
        toast.success(result.message || translate("system:knownHostsCleared"));
      } else {
        toast.error(translate("system:couldNotClearKnownHosts"));
      }
    } catch (error) {
      console.error("Failed to clear known_hosts:", error);
      toast.error(getErrorDetail(error) || translate("system:couldNotClearKnownHosts"));
    } finally {
      setClearingKnownHosts(false);
    }
  };

  const handleCopyPublicKey = async () => {
    if (!sshKey.public_key) return;
    try {
      await navigator.clipboard.writeText(sshKey.public_key);
      toast.success(translate("system:publicKeyCopiedToClipboard"));
    } catch {
      toast.error(translate("agent:copyFailed"));
    }
  };

  return {
    sshKey,
    generatingKey,
    deletingKey,
    clearingKnownHosts,
    testingKey,
    testRepoUrl,
    setTestRepoUrl,
    showDeleteKeyDialog,
    setShowDeleteKeyDialog,
    handleGenerateSSHKey,
    handleDeleteSSHKey,
    handleTestSSHKey,
    handleClearKnownHosts,
    handleCopyPublicKey,
  };
}
