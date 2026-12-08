import { useRef, useState } from "react";

type Props = {
  ruleId: string;
  assetId: string;
  cveId: string;
  api: (path: string) => Promise<{ message: string; format: string }>;
};

export default function AlertMessagePreview({
  ruleId,
  assetId,
  cveId,
  api,
}: Props) {
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);
  const request = useRef(0);

  async function load() {
    const sequence = ++request.current;
    setLoading(true);
    setMessage("");
    setError("");
    try {
      const result = await api(
        `/rules/${encodeURIComponent(ruleId)}/message-preview?cve_id=${encodeURIComponent(cveId)}&asset_id=${encodeURIComponent(assetId)}`,
      );
      if (sequence === request.current) setMessage(result.message);
    } catch (error) {
      if (sequence === request.current)
        setError(
          error instanceof Error ? error.message : "Could not load preview.",
        );
    } finally {
      if (sequence === request.current) setLoading(false);
    }
  }

  return (
    <details
      onToggle={(event) => {
        if (event.currentTarget.open) void load();
      }}
    >
      <summary>Preview alert</summary>
      <p className="help">
        Current saved format and source data. No message is sent and no AI
        request is made. Delivery uses current data, so its content may change.
      </p>
      {loading && <p role="status">Loading preview…</p>}
      {error && <p role="alert">{error}</p>}
      {message && (
        <pre aria-label={`Alert preview for ${cveId}`}>{message}</pre>
      )}
    </details>
  );
}
