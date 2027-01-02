import { useTranslation } from "react-i18next";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";

interface RolePolicyTogglesProps {
  dualCriticHighSeverity: boolean;
  enableProjectSecurityMemory: boolean;
  disabled: boolean;
  onDualCriticChange: (checked: boolean) => void;
  onMemoryChange: (checked: boolean) => void;
}

/**
 * Global policy switches for high-severity Dual-Critic voting and Project Security Memory.
 */
export function RolePolicyToggles({
  dualCriticHighSeverity,
  enableProjectSecurityMemory,
  disabled,
  onDualCriticChange,
  onMemoryChange,
}: RolePolicyTogglesProps) {
  const { t: translate } = useTranslation();

  const toggleItems = [
    {
      id: "role-routing-dual-critic",
      titleKey: "agent:roleRoutingDualCriticTitle",
      descKey: "agent:roleRoutingDualCriticDesc",
      checked: dualCriticHighSeverity,
      onCheckedChange: onDualCriticChange,
    },
    {
      id: "role-routing-security-memory",
      titleKey: "agent:roleRoutingMemoryTitle",
      descKey: "agent:roleRoutingMemoryDesc",
      checked: enableProjectSecurityMemory,
      onCheckedChange: onMemoryChange,
    },
  ];

  return (
    <div className="divide-y divide-border/40 border-y border-border/60">
      {toggleItems.map(item => (
        <div key={item.id} className="flex items-center justify-between gap-4 py-3">
          <div className="space-y-0.5 min-w-0">
            <Label
              htmlFor={item.id}
              className="block text-xs font-medium text-foreground cursor-pointer"
            >
              {translate(item.titleKey)}
            </Label>
            <p className="text-xs leading-relaxed text-muted-foreground">
              {translate(item.descKey)}
            </p>
          </div>
          <Switch
            id={item.id}
            aria-label={translate(item.titleKey)}
            checked={item.checked}
            onCheckedChange={item.onCheckedChange}
            disabled={disabled}
          />
        </div>
      ))}
    </div>
  );
}
