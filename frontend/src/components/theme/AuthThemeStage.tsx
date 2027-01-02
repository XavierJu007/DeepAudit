import type { ThemeName } from "@/shared/config/themes";
import { ArcadeAuthStage } from "./auth-theme-stage/ArcadeAuthStage";
import { DaylightAuthStage } from "./auth-theme-stage/DaylightAuthStage";
import { NixieAuthStage } from "./auth-theme-stage/NixieAuthStage";
import { ObsidianAuthStage } from "./auth-theme-stage/ObsidianAuthStage";

export function AuthThemeStage({
  theme,
  className,
}: {
  theme: ThemeName;
  className?: string;
}) {
  switch (theme) {
    case "arcade":
      return <ArcadeAuthStage className={className} />;
    case "tactical":
      return <ObsidianAuthStage className={className} />;
    case "daylight":
      return <DaylightAuthStage className={className} />;
    case "nixie":
    default:
      return <NixieAuthStage className={className} />;
  }
}
