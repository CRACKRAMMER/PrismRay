// SPDX-License-Identifier: MPL-2.0

import { Checkbox as PrismCheckbox } from "@crackrammer/prism-design-react";
import * as React from "react";
import { cn } from "../../lib/utils.ts";

export interface CheckboxProps
  extends Omit<React.InputHTMLAttributes<HTMLInputElement>, "type" | "size" | "color"> {
  indeterminate?: boolean;
  size?: "sm" | "default";
}

export const Checkbox = React.forwardRef<HTMLInputElement, CheckboxProps>(
  ({ className, size = "default", ...props }, ref) => (
    <PrismCheckbox
      {...props}
      ref={ref}
      wrapLabel={false}
      size={size === "sm" ? "small" : "medium"}
      className={cn("prism-checkbox shrink-0", size === "sm" && "prism-checkbox-sm", className)}
    />
  ),
);

Checkbox.displayName = "Checkbox";
