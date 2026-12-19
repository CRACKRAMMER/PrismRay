// SPDX-License-Identifier: MPL-2.0

import { InlineButton } from "@/components/ui/inline.tsx";
import { Input as PrismInput } from "@crackrammer/prism-design-react";
import * as React from "react";
import { X } from "lucide-react";

import { cn } from "@/lib/utils";
import { splitInputLayoutClasses } from "@/lib/helpers";

const NON_CLEARABLE_TYPES = new Set([
  "number",
  "file",
  "checkbox",
  "radio",
  "range",
  "color",
  "hidden",
  "date",
  "time",
  "datetime-local",
  "month",
  "week",
]);

export interface InputProps extends React.InputHTMLAttributes<HTMLInputElement> {
  /**
   * Show an inline clear (`×`) button when non-empty. Defaults to `true` for
   * text/search/url/email/tel/password inputs and `false` for narrow/special types
   * like `number`, `file`, `date`, or `disabled`/`readOnly` inputs.
   */
  clearable?: boolean;
  /** Optional callback fired in addition to synthetic `onChange` when cleared. */
  onClear?: () => void;
  /** Accessible label for the clear button (defaults to "清除" / "Clear"). */
  clearLabel?: string;
}

const BASE_INPUT_CLASS =
  "flex min-h-8 w-full rounded-[6px] border border-input bg-background px-2.5 py-1.5 text-[13px] max-md:min-h-[var(--m-input-h)] max-md:text-[13px] ring-offset-background file:border-0 file:bg-transparent file:text-xs file:font-medium placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 disabled:cursor-not-allowed disabled:opacity-50 transition-[border-color,box-shadow] duration-150 ease-[cubic-bezier(0.16,1,0.3,1)] [&::-webkit-search-cancel-button]:hidden [&::-ms-clear]:hidden [&::-ms-reveal]:hidden";

function Field({ size, ...props }: React.ComponentProps<"input">) {
  // Keep the existing password tab order and a single, app-owned clear action.
  return <PrismInput {...props} htmlSize={size} visibilityToggle={false} />;
}

const Input = React.forwardRef<HTMLInputElement, InputProps>(
  (
    {
      className,
      type,
      clearable,
      onClear,
      clearLabel,
      value,
      defaultValue,
      onChange,
      disabled,
      readOnly,
      ...props
    },
    ref,
  ) => {
    const innerRef = React.useRef<HTMLInputElement | null>(null);
    const changeFiredByClearRef = React.useRef(false);

    const setMergedRef = React.useCallback(
      (node: HTMLInputElement | null) => {
        innerRef.current = node;
        if (typeof ref === "function") ref(node);
        else if (ref) (ref as React.MutableRefObject<HTMLInputElement | null>).current = node;
      },
      [ref],
    );

    const normalizedType = (type || "text").toLowerCase();
    const isClearableEnabled =
      clearable !== undefined
        ? clearable
        : !disabled && !readOnly && !NON_CLEARABLE_TYPES.has(normalizedType);

    const isControlled = value !== undefined;
    const [uncontrolledHasValue, setUncontrolledHasValue] = React.useState<boolean>(
      () => defaultValue !== undefined && defaultValue !== null && String(defaultValue).length > 0,
    );

    const hasValue = isControlled
      ? value !== null && String(value).length > 0
      : uncontrolledHasValue;

    const showClear = isClearableEnabled && !disabled && !readOnly && hasValue;

    const handleChange = React.useCallback(
      (e: React.ChangeEvent<HTMLInputElement>) => {
        changeFiredByClearRef.current = true;
        if (!isControlled) {
          setUncontrolledHasValue(e.target.value.length > 0);
        }
        onChange?.(e);
      },
      [isControlled, onChange],
    );

    const handleClear = React.useCallback(
      (e: React.MouseEvent<HTMLButtonElement>) => {
        e.preventDefault();
        e.stopPropagation();
        const el = innerRef.current;
        onClear?.();
        if (el) {
          const nativeSetter = Object.getOwnPropertyDescriptor(
            window.HTMLInputElement.prototype,
            "value",
          )?.set;
          changeFiredByClearRef.current = false;
          if (nativeSetter) {
            nativeSetter.call(el, "");
          } else {
            el.value = "";
          }
          el.dispatchEvent(new Event("input", { bubbles: true }));
          if (!changeFiredByClearRef.current && onChange) {
            onChange({
              target: el,
              currentTarget: el,
            } as React.ChangeEvent<HTMLInputElement>);
          }
          if (!isControlled) {
            setUncontrolledHasValue(false);
          }
          el.focus({ preventScroll: true });
        } else if (onChange) {
          onChange({
            target: { value: "", name: props.name || "" },
            currentTarget: { value: "", name: props.name || "" },
          } as unknown as React.ChangeEvent<HTMLInputElement>);
        }
      },
      [isControlled, onChange, onClear, props.name],
    );

    if (!isClearableEnabled) {
      return (
        <Field
          type={type}
          value={value}
          defaultValue={defaultValue}
          onChange={onChange}
          disabled={disabled}
          readOnly={readOnly}
          className={cn(BASE_INPUT_CLASS, className)}
          ref={setMergedRef}
          {...props}
        />
      );
    }

    const { wrapperClass, inputClass } = splitInputLayoutClasses(className);
    const resolvedClearLabel =
      clearLabel ||
      (typeof document !== "undefined" && document.documentElement.lang.startsWith("en")
        ? "Clear"
        : "清除");

    return (
      <div className={cn("relative flex items-center", wrapperClass)}>
        <Field
          type={type}
          value={value}
          defaultValue={defaultValue}
          onChange={handleChange}
          disabled={disabled}
          readOnly={readOnly}
          className={cn(
            BASE_INPUT_CLASS,
            inputClass,
            showClear && "pr-8 max-md:pr-9",
          )}
          ref={setMergedRef}
          {...props}
        />
        {showClear ? (
          <InlineButton
            type="button"
            tabIndex={-1}
            aria-label={resolvedClearLabel}
            title={resolvedClearLabel}
            onPointerDown={(e) => e.preventDefault()}
            onMouseDown={(e) => e.preventDefault()}
            onClick={handleClear}
            className="keep-icon-size absolute inset-y-0 right-1 z-10 my-auto inline-flex h-6 w-6 min-h-0 min-w-0 max-md:h-7 max-md:w-7 items-center justify-center rounded-full text-muted-foreground transition-colors hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <X className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
          </InlineButton>
        ) : null}
      </div>
    );
  },
);
Input.displayName = "Input";

export { Input };
