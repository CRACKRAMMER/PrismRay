// SPDX-License-Identifier: MPL-2.0

import { Button, Checkbox, Input, Slider, Textarea } from "@crackrammer/prism-design-react";
import type { ComponentProps } from "react";

// Navigation, menu rows and embedded fields supply their own layout and states.
// Keep their native props and refs without adding a second label or action.
export function InlineButton(props: Omit<ComponentProps<"button">, "color">) {
  return <Button {...props} variant="text" effect="none" data-ray-inline="" />;
}

type FieldProps = Omit<ComponentProps<"input">, "color" | "size" | "type">;

export function InlineInput(props: FieldProps & { type: "text" | "number" }) {
  return <Input {...props} data-ray-inline="" />;
}

export function InlineCheckbox(props: FieldProps) {
  return <Checkbox {...props} wrapLabel={false} data-ray-inline="" />;
}

export function InlineSlider(props: FieldProps) {
  return <Slider {...props} data-ray-inline="" />;
}

export function InlineTextarea(props: ComponentProps<"textarea">) {
  return <Textarea {...props} data-ray-inline="" />;
}
