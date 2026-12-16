"use client";

import * as React from "react";

import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { Client, TaskClientView } from "@/lib/types";

import { M365Tab } from "./m365-tab";

// Accesses tab (DFIRIA): the client of the task and the accesses of that client
// its agents may use, granted or revoked here. Below, the sections of the
// granted access types (Microsoft 365: authorization and collections).
export function AccessesTab({ taskId }: { taskId: string }) {
  const [view, setView] = React.useState<TaskClientView | null>(null);
  const [clients, setClients] = React.useState<Client[]>([]);
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(() => {
    api
      .taskClient(taskId)
      .then(setView)
      .catch((e) => toast.error((e as Error).message));
  }, [taskId]);

  React.useEffect(() => {
    load();
    api
      .clients()
      .then(setClients)
      .catch(() => setClients([]));
  }, [load]);

  async function run(fn: () => Promise<TaskClientView>) {
    setBusy(true);
    try {
      setView(await fn());
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  if (!view) return null;
  const m365 = view.granted.filter((a) => a.type === "m365" && a.enabled);

  return (
    <div className="space-y-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex flex-wrap items-center gap-2 text-base">
            {t("Client")}
            {view.client && <Badge variant="secondary">{view.client.name}</Badge>}
          </CardTitle>
          <CardDescription>
            {t(
              "The agents can only use the accesses granted here, all of this task's client. The client cannot change while accesses are granted.",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {!view.client ? (
            <div className="flex flex-wrap items-center gap-2">
              <Select onValueChange={(v) => run(() => api.setTaskClient(taskId, Number(v)))} disabled={busy}>
                <SelectTrigger className="w-72">
                  <SelectValue placeholder={t("Assign a client")} />
                </SelectTrigger>
                <SelectContent>
                  {clients.map((c) => (
                    <SelectItem key={c.id} value={String(c.id)}>
                      {c.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          ) : (
            <>
              {view.client.domains.length > 0 && (
                <p className="text-muted-foreground text-xs">
                  {t("Domains: {domains}", { domains: view.client.domains.join(", ") })}
                </p>
              )}
              <div className="space-y-2">
                {view.granted.length === 0 && (
                  <p className="text-muted-foreground text-sm">{t("No access granted to this task")}</p>
                )}
                {view.granted.map((a) => (
                  <div key={a.id} className="flex flex-wrap items-center gap-2 rounded-md border p-2 text-sm">
                    <span className="font-medium">{a.name}</span>
                    <Badge variant="outline">{a.type}</Badge>
                    {!a.enabled && <Badge variant="destructive">{t("Disabled")}</Badge>}
                    <Button
                      size="sm"
                      variant="ghost"
                      className="ml-auto"
                      disabled={busy}
                      onClick={() => run(() => api.revokeTaskAccess(taskId, a.id))}
                    >
                      {t("Revoke")}
                    </Button>
                  </div>
                ))}
              </div>
              {view.available.length > 0 && (
                <div className="flex flex-wrap items-center gap-2">
                  <Select onValueChange={(v) => run(() => api.grantTaskAccess(taskId, Number(v)))} disabled={busy}>
                    <SelectTrigger className="w-72">
                      <SelectValue placeholder={t("Grant an access of this client")} />
                    </SelectTrigger>
                    <SelectContent>
                      {view.available.map((a) => (
                        <SelectItem key={a.id} value={String(a.id)}>
                          {a.name} ({a.type})
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </div>
              )}
              {view.granted.length === 0 && (
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={busy}
                  onClick={() => run(() => api.setTaskClient(taskId, null))}
                >
                  {t("Remove client")}
                </Button>
              )}
            </>
          )}
        </CardContent>
      </Card>

      {m365.length > 0 && (
        <div className="space-y-2">
          <h3 className="font-medium text-sm">{t("Microsoft 365")}</h3>
          <M365Tab key={m365.map((a) => a.id).join(",")} taskId={taskId} accesses={m365} />
        </div>
      )}
    </div>
  );
}
