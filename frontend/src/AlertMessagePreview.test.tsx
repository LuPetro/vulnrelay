import { afterEach, expect, test, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import AlertMessagePreview from "./AlertMessagePreview";

afterEach(cleanup);

test("loads the saved alert lazily without a send request and renders source text safely", async () => {
  const api = vi.fn().mockResolvedValue({
    format: "smart",
    message: "NVD excerpt: <script>untrusted text</script>\nPotential match",
  });
  const { container } = render(
    <AlertMessagePreview
      ruleId="rule"
      assetId="asset"
      cveId="CVE-2026-1234"
      api={api}
    />,
  );
  expect(api).not.toHaveBeenCalled();
  fireEvent.click(screen.getByText("Preview alert"));
  await screen.findByLabelText("Alert preview for CVE-2026-1234");
  expect(api).toHaveBeenCalledWith(
    "/rules/rule/message-preview?cve_id=CVE-2026-1234&asset_id=asset",
  );
  expect(container.querySelector("script")).toBeNull();
  expect(screen.getByText(/NVD excerpt:/).textContent).toContain("<script>");
  expect(screen.getByText(/No message is sent/)).toBeTruthy();
});

test("explains a no-longer-matching CVE and reloads when reopened", async () => {
  const api = vi
    .fn()
    .mockRejectedValueOnce(new Error("This CVE no longer matches"))
    .mockResolvedValue({
      format: "compact",
      message: "Updated source excerpt",
    });
  const { container } = render(
    <AlertMessagePreview
      ruleId="rule"
      assetId="asset"
      cveId="CVE-2026-1234"
      api={api}
    />,
  );
  fireEvent.click(screen.getByText("Preview alert"));
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "no longer matches",
  );
  fireEvent.click(screen.getByText("Preview alert"));
  fireEvent.click(screen.getByText("Preview alert"));
  await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  expect(await screen.findByText("Updated source excerpt")).toBeTruthy();
});
