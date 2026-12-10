import clsx, { type ClassValue } from "clsx";
import { extendTailwindMerge } from "tailwind-merge";

// Resolve conflicting utilities so a caller's className overrides a component's
// defaults (e.g. `w-36` over the base `w-full`). The project's custom text
// sizes must be registered, or `text-2xs` would be read as a colour and drop
// a real `text-muted`.
const twMerge = extendTailwindMerge({
  extend: { classGroups: { "font-size": [{ text: ["2xs"] }] } },
});

export const cn = (...v: ClassValue[]) => twMerge(clsx(v));
