import { useEffect, useRef, useState } from "react";
import { inferAuditDomainFromTemplate } from "@/components/agent/AuditDomainSelector";
import { BUILTIN_PROMPT_TEMPLATE_VALUE } from "@/components/agent/PromptTemplateSelector";
import { getPromptTemplates, type PromptTemplate } from "@/shared/api/prompts";
import type { AuditDomain } from "@/shared/api/agentTasks";

export function usePromptTemplateDomain(onStaticOnlyDomain: () => void) {
  const [promptTemplates, setPromptTemplates] = useState<PromptTemplate[]>([]);
  const [promptTemplateId, setPromptTemplateId] = useState("");
  const [auditDomain, setAuditDomain] = useState<AuditDomain>("security");
  const [domainManuallyOverridden, setDomainManuallyOverridden] = useState(false);
  const domainOverriddenRef = useRef(false);
  const onStaticOnlyDomainRef = useRef(onStaticOnlyDomain);
  onStaticOnlyDomainRef.current = onStaticOnlyDomain;

  const isStaticOnlyDomain = auditDomain === "quality" || auditDomain === "performance";

  function applyAuditDomain(next: AuditDomain) {
    setAuditDomain(next);
    if (next === "quality" || next === "performance") {
      onStaticOnlyDomainRef.current();
    }
  }

  function handleAuditDomainChange(next: AuditDomain) {
    domainOverriddenRef.current = true;
    setDomainManuallyOverridden(true);
    applyAuditDomain(next);
  }

  function handlePromptTemplateChange(nextId: string) {
    setPromptTemplateId(nextId);
    if (domainOverriddenRef.current) return;
    if (nextId === BUILTIN_PROMPT_TEMPLATE_VALUE) {
      applyAuditDomain("security");
      return;
    }
    const matched = promptTemplates.find(pt => pt.id === nextId);
    const inferred = inferAuditDomainFromTemplate(matched?.name, matched?.description);
    if (inferred) {
      applyAuditDomain(inferred);
    }
  }

  useEffect(() => {
    let active = true;
    getPromptTemplates({ is_active: true })
      .then(res => {
        if (!active) return;
        const items = Array.isArray(res?.items) ? res.items : [];
        setPromptTemplates(items);
        if (items.length > 0) {
          const preferred = items.find(pt => pt.is_default) ?? items[0];
          setPromptTemplateId(prev => prev || preferred.id);
          if (!domainOverriddenRef.current) {
            const inferred = inferAuditDomainFromTemplate(preferred.name, preferred.description);
            if (inferred) applyAuditDomain(inferred);
          }
        }
      })
      .catch(() => {
        if (active) setPromptTemplates([]);
      });
    return () => { active = false; };
  }, []);

  return {
    promptTemplates,
    promptTemplateId,
    auditDomain,
    domainManuallyOverridden,
    isStaticOnlyDomain,
    handleAuditDomainChange,
    handlePromptTemplateChange,
  };
}
