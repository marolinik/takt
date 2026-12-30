//! Four Zero-CDN Art-Directed Design Kits for TAKT Studio v2.1.
//!
//! Replaces the single hardcoded dark-graphite palette in `frontend-polished-ui` so
//! generated apps match their domain naturally (e.g., vivid TV Broadcast Bold for Slagalica
//! and quiz games, Paper Light for docs/CRM/finance, Editorial for blogs/portfolios, and
//! Precision Dark for dev tools & trackers) — all 100% offline with inline CSS variables.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DesignKit {
    BroadcastBold,
    PaperLight,
    Editorial,
    PrecisionDark,
}

impl DesignKit {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::BroadcastBold => "broadcast-bold",
            Self::PaperLight => "paper-light",
            Self::Editorial => "editorial",
            Self::PrecisionDark => "precision-dark",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::BroadcastBold => "Broadcast Bold",
            Self::PaperLight => "Paper Light",
            Self::Editorial => "Editorial",
            Self::PrecisionDark => "Precision Dark",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "broadcast-bold" | "broadcast" | "tv" | "game" => Some(Self::BroadcastBold),
            "paper-light" | "light" | "paper" => Some(Self::PaperLight),
            "editorial" | "magazine" | "serif" => Some(Self::Editorial),
            "precision-dark" | "dark" | "precision" => Some(Self::PrecisionDark),
            _ => None,
        }
    }

    /// Picks the best art-directed kit for a prompt unless the user explicitly specified one.
    pub fn select_for_prompt(prompt: &str, explicit: Option<&str>) -> Self {
        if let Some(raw) = explicit
            && !raw.trim().is_empty()
            && !raw.trim().eq_ignore_ascii_case("auto")
            && let Some(kit) = Self::parse(raw)
        {
            return kit;
        }
        let low = prompt.to_ascii_lowercase();
        if [
            "slagalica",
            "kviz",
            "quiz",
            "game",
            "igra",
            "trivia",
            "arcade",
            "tv ",
            "broadcast",
            "scoreboard",
            "turnir",
            "asocijacije",
            "skocko",
        ]
        .iter()
        .any(|k| low.contains(k))
        {
            return Self::BroadcastBold;
        }
        if [
            "blog",
            "magazine",
            "editorial",
            "portfolio",
            "news",
            "article",
            "journal",
            "recipe",
            "showcase",
        ]
        .iter()
        .any(|k| low.contains(k))
        {
            return Self::Editorial;
        }
        if [
            "crm",
            "invoice",
            "finance",
            "budget",
            "calendar",
            "notes",
            "document",
            "form",
            "light mode",
            "svetla",
            "clinic",
            "booking",
            "store",
            "shop",
        ]
        .iter()
        .any(|k| low.contains(k))
        {
            return Self::PaperLight;
        }
        Self::PrecisionDark
    }

    /// Returns exact zero-CDN CSS palette, surface hierarchy, and craft rules injected into builder prompts.
    pub fn prompt_directive(self) -> &'static str {
        match self {
            Self::BroadcastBold => "\
## Active Design Kit: Broadcast Bold (Vivid TV Studio — Zero CDN)
- Aesthetic: High-contrast broadcast game-show energy with tactile letter/number tiles, bold tabular scoreboards, and crisp studio lighting.
- Palette: Canvas `#0B1636` (deep broadcast navy), elevated stage panels `#142659` with subtle radial spotlight gradient, interactive tile/button primary `#1D4ED8`, electric sky accent `#38BDF8`, radiant gold `#FBBF24` for timers/jackpots/active highlights, crimson `#E11D48` for errors/wrong answers, verified emerald `#10B981` for wins, crisp white text `#F8FAFC`.
- Typography & Components: Bold geometric headings (`font-weight: 800`), `font-variant-numeric: tabular-nums` on every timer and score, chunky tactile clickable tiles (`min-height: 48px`, `border-radius: 12px`, clear focus/hover lift), responsive single-screen stage without overflowing 320px viewports.
- Zero external fonts or CDNs — pure inline `<style>` using system geometric stack + CSS custom properties.",

            Self::PaperLight => "\
## Active Design Kit: Paper Light (Crisp Daylight Workspace — Zero CDN)
- Aesthetic: Calm, ultra-legible daylight productivity app inspired by modern notebooks and Notion/Stripe craft.
- Palette: Canvas `#FBF9F6` (warm alabaster), elevated cards `#FFFFFF` with crisp `1px solid #E4E4E7` hairline borders and subtle diffused shadow, primary ink `#18181B`, secondary ink `#52525B`, primary CTA `#059669` (crisp emerald) with white text, subtle hover surface `#F4F4F5`, amber `#D97706` warnings, crimson `#DC2626` destructive actions.
- Typography & Components: Clean system sans UI with generous whitespace (`padding: 20px-28px`), sharp table/card alignment, `tabular-nums` for figures/dates, subtle pill status badges, clean input focus rings, full mobile responsiveness down to 320px.
- Zero external fonts or CDNs — pure inline `<style>` with CSS custom properties.",

            Self::Editorial => "\
## Active Design Kit: Editorial (Warm Magazine Craft — Zero CDN)
- Aesthetic: Refined editorial reading & showcase layout with high typographic contrast and generous vertical rhythm.
- Palette: Canvas `#FAF7F2` (warm parchment), surface cards `#FFFFFF`, hairline rules `#E7E0D6`, primary ink `#1C1917`, muted ink `#57534E`, vermilion accent `#C2410C`, deep forest verified accent `#15803D`.
- Typography & Components: Expressive system serif headings (`Georgia, 'Times New Roman', serif`, tight tracking `-0.02em`) paired with crisp sans body copy, editorial pull-quotes/cards, balanced reading measure (`max-width: 72ch`), responsive grid collapsing cleanly at 320px.
- Zero external fonts or CDNs — pure inline `<style>` with CSS custom properties.",

            Self::PrecisionDark => "\
## Active Design Kit: Precision Dark (Calm Linear-Grade Workbench — Zero CDN)
- Aesthetic: Calm, high-density neutral dark workbench with crisp tonal layering and zero garish neon bloat.
- Palette: Canvas `#12131A`, recessed well `#0D0E15`, elevated panels `#1A1B22` and `#1E1F26`, hover surface `#292931`, subtle borders `#2E303B`, primary ink `#E3E1EC`, muted ink `#94A3B8`, crisp emerald primary/verified `#10B981` / `#68DBA9`, amber `#FFB77D` for active/in-progress, crimson `#F87171` for errors.
- Typography & Components: Clean system sans + monospace IDs/badges with `tabular-nums`, keyboard-friendly pills and compact cards, crisp 1px borders, responsive split/stack layout down to 320px.
- Zero external fonts or CDNs — pure inline `<style>` with CSS custom properties.",
        }
    }

    pub fn catalog_json() -> serde_json::Value {
        serde_json::json!([
            {
                "id": "broadcast-bold",
                "label": "Broadcast Bold",
                "summary": "Vivid TV studio navy, gold & sky tiles — ideal for quizzes, Slagalica & games",
                "swatches": ["#0B1636", "#1D4ED8", "#38BDF8", "#FBBF24", "#E11D48"]
            },
            {
                "id": "paper-light",
                "label": "Paper Light",
                "summary": "Crisp warm alabaster daylight UI — ideal for CRM, finance, forms & notes",
                "swatches": ["#FBF9F6", "#FFFFFF", "#18181B", "#059669", "#2563EB"]
            },
            {
                "id": "editorial",
                "label": "Editorial",
                "summary": "Warm parchment & serif typography — ideal for blogs, docs & portfolios",
                "swatches": ["#FAF7F2", "#FFFFFF", "#1C1917", "#C2410C", "#15803D"]
            },
            {
                "id": "precision-dark",
                "label": "Precision Dark",
                "summary": "Calm neutral dark workbench — ideal for dev tools, trackers & dashboards",
                "swatches": ["#12131A", "#1E1F26", "#E3E1EC", "#10B981", "#FFB77D"]
            }
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selects_appropriate_design_kits_by_domain_and_override() {
        assert_eq!(
            DesignKit::select_for_prompt("Napravi TV Slagalicu sa svih 6 igara", None),
            DesignKit::BroadcastBold
        );
        assert_eq!(
            DesignKit::select_for_prompt("Build a B2B CRM with invoices", None),
            DesignKit::PaperLight
        );
        assert_eq!(
            DesignKit::select_for_prompt("Personal engineering blog and portfolio", None),
            DesignKit::Editorial
        );
        assert_eq!(
            DesignKit::select_for_prompt("Build a Linear issue tracker", None),
            DesignKit::PrecisionDark
        );
        assert_eq!(
            DesignKit::select_for_prompt("Build a Linear issue tracker", Some("paper-light")),
            DesignKit::PaperLight
        );
    }
}
