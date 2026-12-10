import { cn } from "./cn";

test("caller classes override component defaults", () => {
  expect(cn("w-full h-8", "w-36")).toBe("h-8 w-36");
});

test("custom text size does not drop text colour", () => {
  expect(cn("text-muted", "text-2xs")).toBe("text-muted text-2xs");
  expect(cn("text-xs", "text-2xs")).toBe("text-2xs");
});
