// SPDX-License-Identifier: MPL-2.0

import { Switch as PrismSwitch } from "@crackrammer/prism-design-react";
import type { ComponentProps } from "react";
import { cn } from "@/lib/utils";

type SwitchProps = Omit<ComponentProps<"input">, "type" | "size" | "color" | "onChange"> & {
  onCheckedChange?: (checked: boolean) => void;
};

export function Switch({ className, onCheckedChange, onKeyDown, ...props }: SwitchProps) {
  return (
    <span className="relative inline-flex shrink-0 items-center has-disabled:opacity-50">
      <PrismSwitch
        {...props}
        wrapLabel={false}
        onChange={(event) => onCheckedChange?.(event.currentTarget.checked)}
        onKeyDown={(event) => {
          onKeyDown?.(event);
          // Keep the previous button's Enter activation without submitting its form.
          if (event.key === "Enter" && !event.defaultPrevented && !event.nativeEvent.isComposing) {
            event.preventDefault();
            if (!event.repeat) event.currentTarget.click();
          }
        }}
        className={cn(
          "peer inline-flex h-5 w-9 max-md:h-6 max-md:w-11 shrink-0 cursor-pointer items-center rounded-full border-2 border-transparent p-0 transition-colors duration-150 ease-[cubic-bezier(0.16,1,0.3,1)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 focus-visible:ring-offset-background disabled:cursor-not-allowed checked:bg-primary not-checked:bg-input",
          className,
        )}
      />
      {/* Use the same translated thumb in both states for consistent subpixel rendering. */}
      <span
        aria-hidden="true"
        className="pointer-events-none absolute left-[2px] block h-4 w-4 max-md:h-5 max-md:w-5 rounded-full bg-background shadow-xs ring-0 transition-transform duration-150 ease-[cubic-bezier(0.16,1,0.3,1)] translate-x-0 peer-checked:translate-x-4 max-md:peer-checked:translate-x-5"
      />
    </span>
  );
}
