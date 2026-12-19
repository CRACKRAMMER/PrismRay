// SPDX-License-Identifier: MPL-2.0

import { Button as PrismButton } from "@crackrammer/prism-design-react"
import * as React from "react"
import { Slot } from "@radix-ui/react-slot"
import { cva, type VariantProps } from "class-variance-authority"

import { cn } from "@/lib/utils"

const buttonVariants = cva(
    "inline-flex shrink-0 items-center justify-center whitespace-nowrap rounded-[6px] text-[13px] font-medium leading-none ring-offset-background transition-[color,background-color,border-color,opacity,transform,box-shadow] duration-150 ease-[cubic-bezier(0.16,1,0.3,1)] active:scale-[0.97] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1 disabled:pointer-events-none disabled:opacity-50",
    {
        variants: {
            variant: {
                default: "bg-primary text-primary-foreground hover:bg-primary/90",
                destructive:
                    "bg-destructive text-destructive-foreground hover:bg-destructive/90",
                outline:
                    "border border-input bg-background hover:bg-accent hover:text-accent-foreground",
                secondary:
                    "bg-secondary text-secondary-foreground hover:bg-secondary/80",
                ghost: "hover:bg-accent hover:text-accent-foreground",
                link: "text-primary underline-offset-4 hover:underline",
            },
            size: {
                default: "min-h-8 px-3 py-1.5 text-[13px] max-md:min-h-[var(--m-btn-h)] max-md:px-3 max-md:text-[13px]",
                sm: "min-h-7 rounded-[6px] px-2.5 py-1 text-xs max-md:min-h-[var(--m-btn-sm-h)] max-md:px-2.5 max-md:text-xs",
                lg: "min-h-9 rounded-[6px] px-5 py-2 text-sm max-md:min-h-[var(--m-btn-lg-h)] max-md:px-4 max-md:text-sm",
                icon: "h-8 w-8 min-h-8 min-w-8 max-md:h-[var(--m-btn-icon)] max-md:w-[var(--m-btn-icon)] max-md:min-h-[var(--m-btn-icon)] max-md:min-w-[var(--m-btn-icon)]",
            },
        },
        defaultVariants: {
            variant: "default",
            size: "default",
        },
    }
)

const variants = {
  default: { preset: "primary" },
  destructive: { preset: "danger" },
  outline: { preset: "secondary" },
  secondary: { variant: "filled" },
  ghost: { variant: "text" },
  link: { variant: "link" },
} as const;

export interface ButtonProps
    extends Omit<React.ButtonHTMLAttributes<HTMLButtonElement>, "color">,
    VariantProps<typeof buttonVariants> {
    asChild?: boolean
}

const Button = React.forwardRef<HTMLButtonElement, ButtonProps>(
    ({ className, variant, size, asChild = false, ...props }, ref) => {
        const classes = cn(buttonVariants({ variant, size, className }))
        if (asChild) return <Slot ref={ref} className={classes} {...props} />
        return (
            <PrismButton
                {...props}
                ref={ref}
                {...variants[variant ?? "default"]}
                size={size === "sm" ? "small" : size === "lg" ? "large" : "medium"}
                effect="none"
                className={classes}
            />
        )
    }
)
Button.displayName = "Button"

export { Button, buttonVariants }
