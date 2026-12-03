"use client";

import { Suspense, useEffect, useRef, useState } from "react";
import { useSearchParams } from "next/navigation";
import Link from "next/link";
import { sanitizeNextUrl } from "@multica/core/auth";
import { Card, CardDescription, CardHeader, CardTitle } from "@multica/ui/components/ui/card";
import { useT } from "@multica/views/i18n";
import { setLoggedInCookie } from "@/features/auth/auth-cookie";
import { verifyPassportLogin } from "@/features/auth/passport-client";

function PassportCallback() {
  const { t } = useT("auth");
  const params = useSearchParams();
  const code = params.get("code");
  const state = params.get("state");
  const started = useRef(false);
  const [failure, setFailure] = useState<string | null>(null);

  useEffect(() => {
    if (!code || !state || started.current) return;
    started.current = true;
    void verifyPassportLogin(code, state).then((next) => {
      setLoggedInCookie();
      // A fresh load initializes the standard cookie-backed auth store. The
      // login page also resolves invitations and onboarding for a bare login.
      window.location.replace(sanitizeNextUrl(next ?? null) || "/login");
    }).catch((err: unknown) => {
      setFailure(err instanceof Error ? err.message : "");
    });
  }, [code, state]);

  const failed = !code || !state || failure !== null;
  const description = failure === "passport_account_not_linked"
    ? "Ask your administrator to link your Passport account to Multica."
    : failure === "passport_state_invalid"
      ? t(($) => $.web.callback.invalid_state)
      : t(($) => $.web.callback.login_failed);

  return (
    <div className="flex min-h-screen items-center justify-center px-4">
      <Card className="w-full max-w-sm">
        <CardHeader className="text-center">
          <CardTitle className="text-display-sm">{failed ? t(($) => $.web.callback.failed_title) : t(($) => $.web.callback.signing_in)}</CardTitle>
          {failed && <>
            <CardDescription role="alert">{description}</CardDescription>
            <Link className="text-primary underline-offset-4 hover:underline" href="/login">{t(($) => $.web.callback.back_to_login)}</Link>
          </>}
        </CardHeader>
      </Card>
    </div>
  );
}

export default function Page() {
  return <Suspense fallback={null}><PassportCallback /></Suspense>;
}
