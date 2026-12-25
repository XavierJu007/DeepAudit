import React, { useEffect, useState } from "react";
import DOMPurify from "dompurify";

export function WidgetFrame({ notice }: { notice: string }) {
  const [payload, setPayload] = useState<string>("");

  useEffect(() => {
    window.addEventListener("message", (event) => {
      setPayload(String(event.data));
    });
  }, []);

  const safeNotice = DOMPurify.sanitize(notice);

  return (
    <ProtectedRoute roles={["admin"]}>
      <div>
        <div dangerouslySetInnerHTML={{ __html: safeNotice }} />
        <span>{payload}</span>
      </div>
    </ProtectedRoute>
  );
}
