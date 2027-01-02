import { Activity, CheckCircle, Settings, Shield } from 'lucide-react';
import { useTranslation } from "react-i18next";
import type { AuditRuleSet } from '@/shared/api/rules';

interface RuleSetsStatsProps {
  ruleSets: AuditRuleSet[];
}

export function RuleSetsStats({ ruleSets }: RuleSetsStatsProps) {
  const { t: translate } = useTranslation();

  return (
    <div className="grid grid-cols-2 md:grid-cols-4 gap-y-4 md:gap-y-0 md:divide-x md:divide-border/50 border-b border-border/60 pb-5 relative z-10">
      <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
        <div className="flex items-center gap-1.5">
          <Shield className="w-3.5 h-3.5 text-primary shrink-0" />
          <p className="stat-label">{translate("rulesPrompts:totalRuleSets")}</p>
        </div>
        <p className="stat-value tabular-nums text-primary mt-1">{ruleSets.length}</p>
      </div>

      <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
        <div className="flex items-center gap-1.5">
          <Settings className="w-3.5 h-3.5 text-sky-600 dark:text-sky-400 shrink-0" />
          <p className="stat-label">{translate("rulesPrompts:systemRuleSets")}</p>
        </div>
        <p className="stat-value tabular-nums text-sky-700 dark:text-sky-400 mt-1">{ruleSets.filter(r => r.is_system).length}</p>
      </div>

      <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
        <div className="flex items-center gap-1.5">
          <CheckCircle className="w-3.5 h-3.5 text-emerald-600 dark:text-emerald-400 shrink-0" />
          <p className="stat-label">{translate("rulesPrompts:totalRules")}</p>
        </div>
        <p className="stat-value tabular-nums text-emerald-700 dark:text-emerald-400 mt-1">{ruleSets.reduce((acc, r) => acc + r.rules_count, 0)}</p>
      </div>

      <div className="min-w-0 md:px-6 md:first:pl-0 md:last:pr-0">
        <div className="flex items-center gap-1.5">
          <Activity className="w-3.5 h-3.5 text-amber-600 dark:text-amber-400 shrink-0" />
          <p className="stat-label">{translate("rulesPrompts:enabledRules")}</p>
        </div>
        <p className="stat-value tabular-nums text-amber-700 dark:text-amber-400 mt-1">{ruleSets.reduce((acc, r) => acc + r.enabled_rules_count, 0)}</p>
      </div>
    </div>
  );
}
