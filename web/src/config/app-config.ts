import { t } from "@/i18n";

import packageJson from "../../package.json";

const currentYear = new Date().getFullYear();

export const APP_CONFIG = {
  name: "DFIRIA",
  version: packageJson.version,
  copyright: `© ${currentYear}, DFIRIA · based on ARTEX (AGPL-3.0).`,
  meta: {
    title: t("DFIRIA — Incident Response & DFIR Console"),
    description: t("Console for the LLM-driven incident response and digital forensics platform"),
  },
};
