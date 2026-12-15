export function selectDemo(select: HTMLSelectElement, value: string) {
  if (select.value === value) return;
  select.focus();
  select.click();
  Object.getOwnPropertyDescriptor(
    HTMLSelectElement.prototype,
    "value",
  )!.set!.call(select, value);
  select.dispatchEvent(new Event("input", { bubbles: true }));
  select.dispatchEvent(new Event("change", { bubbles: true }));
}
export function toggleReading(button: HTMLButtonElement, open: boolean) {
  if ((button.getAttribute("aria-expanded") === "true") !== open)
    button.click();
}
export function differenceRange(declared: string, recorded: string) {
  let start = 0;
  while (
    start < declared.length &&
    start < recorded.length &&
    declared[start] === recorded[start]
  )
    start++;
  let end = recorded.length,
    tail = declared.length;
  while (
    end > start &&
    tail > start &&
    recorded[end - 1] === declared[tail - 1]
  ) {
    end--;
    tail--;
  }
  return { start, end };
}
export function decorateDifference(root: HTMLElement) {
  const row = root.querySelector(".comparison-row:nth-child(4)");
  const declared = row?.querySelector(".declared-value code")?.textContent;
  const aws = row?.querySelector<HTMLElement>(".recorded-value code");
  if (declared == null || !aws || aws.querySelector("mark")) return;
  const recorded = aws.textContent ?? "";
  const { start, end } = differenceRange(declared, recorded);
  if (end <= start) return;
  const mark = document.createElement("mark");
  mark.className = "film-policy-difference";
  mark.textContent = recorded.slice(start, end);
  aws.replaceChildren(
    document.createTextNode(recorded.slice(0, start)),
    mark,
    document.createTextNode(recorded.slice(end)),
  );
  if (aws.textContent !== recorded)
    throw new Error("Film decoration changed an AWS value");
}
