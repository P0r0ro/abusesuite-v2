import { useEffect, useState } from "react";

export type Theme = "light" | "dark" | "system";

function apply(t: Theme) {
  const dark = t === "dark" || (t === "system" && matchMedia("(prefers-color-scheme: dark)").matches);
  document.documentElement.classList.toggle("dark", dark);
}

export function useTheme() {
  const [theme, setTheme] = useState<Theme>(() => (localStorage.getItem("abs.theme") as Theme) || "system");
  useEffect(() => {
    if (theme === "system") localStorage.removeItem("abs.theme");
    else localStorage.setItem("abs.theme", theme);
    apply(theme);
    if (theme !== "system") return;
    const mq = matchMedia("(prefers-color-scheme: dark)");
    const on = () => apply("system");
    mq.addEventListener("change", on);
    return () => mq.removeEventListener("change", on);
  }, [theme]);
  return [theme, setTheme] as const;
}
