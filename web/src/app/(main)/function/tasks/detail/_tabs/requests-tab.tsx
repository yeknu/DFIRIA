"use client";

import * as React from "react";

import { CheckIcon, RotateCcwIcon, TrashIcon, XIcon } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, EmptyDescription, EmptyHeader, EmptyTitle } from "@/components/ui/empty";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { OperatorRequest, OperatorRequestStatus } from "@/lib/types";

// Requests tab (DFIRIA): the board of what the investigation needs from the
// operator — accesses to obtain from the client and context questions only a
// person can answer. Agents add entries without pausing; the operator answers
// here when they can, and each decision reaches the planner as an operator hint.
export function RequestsTab({ taskId }: { taskId: string }) {
  const [items, setItems] = React.useState<OperatorRequest[] | null>(null);
  const [error, setError] = React.useState("");
  const [drafts, setDrafts] = React.useState<Record<number, string>>({});
  const [busy, setBusy] = React.useState<number | null>(null);

  const load = React.useCallback(() => {
    api
      .operatorRequests(taskId)
      .then((r) => {
        setItems(r);
        setError("");
      })
      .catch((e) => setError((e as Error).message));
  }, [taskId]);

  React.useEffect(() => {
    load();
    // Agents add requests mid-run; a light poll keeps the board current.
    const stopPolling = setVisibleInterval(load, 15000);
    return stopPolling;
  }, [load]);

  async function resolve(req: OperatorRequest, status: OperatorRequestStatus) {
    setBusy(req.id);
    try {
      await api.resolveOperatorRequest(taskId, req.id, status, (drafts[req.id] ?? "").trim());
      setDrafts((prev) => {
        const next = { ...prev };
        delete next[req.id];
        return next;
      });
      load();
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setBusy(null);
    }
  }

  async function remove(id: number) {
    try {
      await api.deleteOperatorRequest(taskId, id);
      load();
    } catch (e) {
      setError((e as Error).message);
    }
  }

  const rank = { blocking: 0, high: 1, normal: 2 } as const;
  const pending = (items ?? []).filter((r) => r.status === "open").sort((a, b) => rank[a.priority] - rank[b.priority]);
  const resolved = (items ?? []).filter((r) => r.status !== "open").reverse();

  const statusLabel: Record<OperatorRequestStatus, string> = {
    open: t("open"),
    answered: t("answered"),
    granted: t("granted"),
    denied: t("denied"),
    dismissed: t("dismissed"),
  };

  function header(req: OperatorRequest) {
    return (
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant={req.kind === "access" ? "default" : "secondary"}>
          {req.kind === "access" ? t("Access needed") : t("Question")}
        </Badge>
        {req.access_type ? <code className="rounded bg-muted px-1.5 py-0.5 text-xs">{req.access_type}</code> : null}
        {req.priority === "blocking" ? <Badge variant="destructive">{t("blocking")}</Badge> : null}
        {req.priority === "high" ? <Badge variant="outline">{t("high priority")}</Badge> : null}
        <span className="ml-auto text-muted-foreground text-xs">
          #{req.id}
          {req.asked_by ? ` · ${t("asked by {agent}", { agent: req.asked_by })}` : ""}
        </span>
      </div>
    );
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle>{t("Operator requests")}</CardTitle>
        <CardDescription>
          {t(
            "Accesses and context questions the investigation needs from you. Answer when you can: the agents keep working meanwhile and pick up each answer on their next round.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-6">
        {error ? <p className="text-destructive text-sm">{error}</p> : null}
        {items === null ? (
          <Skeleton className="h-24 w-full" />
        ) : items.length === 0 ? (
          <Empty>
            <EmptyHeader>
              <EmptyTitle>{t("No requests yet")}</EmptyTitle>
              <EmptyDescription>
                {t("The agents list here the accesses they need and the questions only a person can answer.")}
              </EmptyDescription>
            </EmptyHeader>
          </Empty>
        ) : (
          <>
            <section className="flex flex-col gap-3">
              <h3 className="font-medium text-sm">{t("Pending ({count})", { count: pending.length })}</h3>
              {pending.map((req) => (
                <div key={req.id} className="flex flex-col gap-2 rounded-md border p-3">
                  {header(req)}
                  <p className="whitespace-pre-wrap font-medium text-sm">{req.subject}</p>
                  {req.detail ? (
                    <p className="whitespace-pre-wrap text-muted-foreground text-sm">{req.detail}</p>
                  ) : null}
                  <Textarea
                    rows={2}
                    placeholder={
                      req.kind === "access"
                        ? t(
                            "How the access was provided: account, scope, where the credential is kept. Do not paste a password or key here.",
                          )
                        : t("Type your answer…")
                    }
                    value={drafts[req.id] ?? ""}
                    onChange={(e) => setDrafts((prev) => ({ ...prev, [req.id]: e.target.value }))}
                  />
                  <div className="flex flex-wrap gap-2">
                    {req.kind === "access" ? (
                      <>
                        <Button
                          size="sm"
                          disabled={busy === req.id || !(drafts[req.id] ?? "").trim()}
                          onClick={() => resolve(req, "granted")}
                        >
                          <CheckIcon /> {t("Grant")}
                        </Button>
                        <Button
                          size="sm"
                          variant="outline"
                          disabled={busy === req.id}
                          onClick={() => resolve(req, "denied")}
                        >
                          <XIcon /> {t("Deny")}
                        </Button>
                      </>
                    ) : (
                      <Button
                        size="sm"
                        disabled={busy === req.id || !(drafts[req.id] ?? "").trim()}
                        onClick={() => resolve(req, "answered")}
                      >
                        <CheckIcon /> {t("Answer")}
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="ghost"
                      disabled={busy === req.id}
                      onClick={() => resolve(req, "dismissed")}
                    >
                      {t("Dismiss")}
                    </Button>
                  </div>
                </div>
              ))}
            </section>
            {resolved.length > 0 ? (
              <section className="flex flex-col gap-3">
                <h3 className="font-medium text-sm">{t("Resolved ({count})", { count: resolved.length })}</h3>
                <div className="flex flex-col divide-y">
                  {resolved.map((req) => (
                    <div key={req.id} className="flex flex-col gap-1.5 py-2.5">
                      {header(req)}
                      <p className="whitespace-pre-wrap text-sm">{req.subject}</p>
                      <div className="flex flex-wrap items-start gap-2">
                        <Badge variant="outline">{statusLabel[req.status]}</Badge>
                        {req.answer ? <p className="min-w-0 flex-1 whitespace-pre-wrap text-sm">{req.answer}</p> : null}
                        <div className="ml-auto flex items-center gap-1">
                          <Button
                            size="icon"
                            variant="ghost"
                            className="size-7"
                            aria-label={t("Reopen")}
                            title={t("Reopen")}
                            onClick={() => resolve(req, "open")}
                          >
                            <RotateCcwIcon />
                          </Button>
                          <Button
                            size="icon"
                            variant="ghost"
                            className="size-7"
                            aria-label={t("Delete request")}
                            title={t("Delete request")}
                            onClick={() => remove(req.id)}
                          >
                            <TrashIcon />
                          </Button>
                        </div>
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            ) : null}
          </>
        )}
      </CardContent>
    </Card>
  );
}
