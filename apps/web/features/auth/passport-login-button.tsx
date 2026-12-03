"use client";

import { useEffect, useState } from "react";
import { Button } from "@multica/ui/components/ui/button";
import { useT } from "@multica/views/i18n";
import { beginPassportLogin, passportEnabled } from "./passport-client";

export function PassportLoginButton({ next }: { next?: string | null }) {
  const { t } = useT("auth");
  const [enabled, setEnabled] = useState(false);
  const [pending, setPending] = useState(false);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    const controller = new AbortController();
    void passportEnabled(controller.signal).then((value) => {
      if (!controller.signal.aborted) setEnabled(value);
    }).catch(() => {});
    return () => controller.abort();
  }, []);

  if (!enabled) return null;
  return (
    <div className="mb-3 space-y-2">
      <Button type="button" variant="outline" size="lg" className="w-full"
        disabled={pending} aria-busy={pending} onClick={() => {
          setPending(true);
          setFailed(false);
          void beginPassportLogin(next).then((url) => {
            window.location.assign(url);
          }).catch(() => {
            setPending(false);
            setFailed(true);
          });
        }}>
        Continue with Passport
      </Button>
      {failed && <p role="alert" className="text-body text-destructive">{t(($) => $.web.callback.login_failed)}</p>}
    </div>
  );
}
