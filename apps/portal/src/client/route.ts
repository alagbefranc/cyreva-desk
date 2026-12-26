/**
 * Hash routes. A route is made of fixed words and UUIDs only: never text
 * from the API, never anything typed. Whatever else is in the hash is the
 * start page.
 */
import { isUuid } from "./decode.ts";

export type Route =
  | { name: "waiting" }
  | { name: "alerts" }
  | { name: "alert"; id: string }
  | { name: "computers" }
  | { name: "tickets" }
  | { name: "ticket-new" }
  | { name: "ticket"; id: string }
  | { name: "updates" }
  | { name: "safety" };

export const START: Route = { name: "waiting" };

export function parseRoute(hash: string): Route {
  const parts = hash.replace(/^#\/?/, "").split("/");
  const [a, b] = parts;
  if (parts.length === 1) {
    if (a === "waiting" || a === "alerts" || a === "computers" || a === "tickets" || a === "updates" || a === "safety") return { name: a };
  }
  if (parts.length === 2) {
    if (a === "alerts" && isUuid(b)) return { name: "alert", id: b };
    if (a === "tickets" && b === "new") return { name: "ticket-new" };
    if (a === "tickets" && isUuid(b)) return { name: "ticket", id: b };
  }
  return START;
}

export function routeHash(route: Route): string {
  switch (route.name) {
    case "alert":
      return isUuid(route.id) ? `#/alerts/${route.id}` : "#/alerts";
    case "ticket":
      return isUuid(route.id) ? `#/tickets/${route.id}` : "#/tickets";
    case "ticket-new":
      return "#/tickets/new";
    default:
      return `#/${route.name}`;
  }
}

/** The navigation item a route belongs to. */
export function section(route: Route): "waiting" | "alerts" | "computers" | "tickets" | "updates" | "safety" {
  if (route.name === "alert") return "alerts";
  if (route.name === "ticket" || route.name === "ticket-new") return "tickets";
  return route.name;
}
