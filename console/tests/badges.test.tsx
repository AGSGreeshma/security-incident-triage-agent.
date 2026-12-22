/**
 * Severity is never carried by colour alone.
 *
 * Each level has to be distinguishable in greyscale and to a screen reader,
 * so these tests assert the glyph, the word and the accessible name - the
 * three channels that do not depend on seeing the hue.
 */

import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { DecisionBadge, PlanStatusBadge, SeverityBadge, WarnBadge } from "@/components/Badges";
import type { Severity } from "@/lib/types";

const LEVELS: Severity[] = ["critical", "high", "medium", "low", "info"];

describe("SeverityBadge", () => {
  it.each(LEVELS)("names %s in text", (level) => {
    render(<SeverityBadge severity={level} />);
    expect(screen.getByText(level)).toBeInTheDocument();
  });

  it.each(LEVELS)("gives %s an accessible name", (level) => {
    render(<SeverityBadge severity={level} />);
    expect(screen.getByLabelText(`severity ${level}`)).toBeInTheDocument();
  });

  it("gives each level a distinct glyph", () => {
    const glyphs = LEVELS.map((level) => {
      const { container, unmount } = render(<SeverityBadge severity={level} />);
      const glyph = container.querySelector("[aria-hidden='true']")?.textContent ?? "";
      unmount();
      return glyph;
    });
    expect(new Set(glyphs).size).toBe(LEVELS.length);
  });

  it("says 'not triaged' rather than inventing a severity", () => {
    render(<SeverityBadge severity={null} />);
    expect(screen.getByLabelText("not triaged")).toBeInTheDocument();
  });

  it("does not trust an unknown severity from the API", () => {
    // @ts-expect-error - an API that invents a level must not break the page
    render(<SeverityBadge severity="catastrophic" />);
    expect(screen.getByLabelText("not triaged")).toBeInTheDocument();
  });
});

describe("DecisionBadge", () => {
  it("spells out needs_action", () => {
    render(<DecisionBadge decision="needs_action" />);
    expect(screen.getByText("needs action")).toBeInTheDocument();
  });

  it("explains needs_human on hover", () => {
    render(<DecisionBadge decision="needs_human" />);
    expect(screen.getByText("needs human")).toHaveAttribute(
      "title",
      expect.stringContaining("an analyst decides"),
    );
  });

  it("says a verdict is awaited rather than showing nothing", () => {
    render(<DecisionBadge decision={null} />);
    expect(screen.getByText("awaiting triage")).toBeInTheDocument();
  });
});

describe("PlanStatusBadge", () => {
  it("renders a status as words", () => {
    render(<PlanStatusBadge status="awaiting_approval" />);
    expect(screen.getByText("awaiting approval")).toBeInTheDocument();
  });

  it("says there is no plan", () => {
    render(<PlanStatusBadge status={null} />);
    expect(screen.getByText("no plan")).toBeInTheDocument();
  });
});

describe("WarnBadge", () => {
  it("renders untrusted children as text", () => {
    render(<WarnBadge>{"<script>x</script>"}</WarnBadge>);
    expect(screen.getByText("<script>x</script>")).toBeInTheDocument();
  });
});
