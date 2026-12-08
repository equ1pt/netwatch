use egui::{Color32, FontFamily, FontId, Margin, RichText, Rounding, Stroke, TextStyle};

pub const BG_BASE: Color32 = Color32::from_rgb(15, 20, 27); // #0F141B
pub const BG_SURFACE: Color32 = Color32::from_rgb(22, 29, 39); // #161D27
pub const BG_ELEVATED: Color32 = Color32::from_rgb(29, 38, 52); // #1D2634
pub const BG_HOVER: Color32 = Color32::from_rgb(36, 48, 66); // #243042
pub const BORDER: Color32 = Color32::from_rgb(40, 52, 70); // #283446

pub const TEXT_PRIMARY: Color32 = Color32::from_rgb(230, 237, 243); // #E6EDF3
pub const TEXT_SECONDARY: Color32 = Color32::from_rgb(148, 163, 184); // #94A3B8
pub const TEXT_MUTED: Color32 = Color32::from_rgb(100, 116, 139); // #64748B

pub const ACCENT: Color32 = Color32::from_rgb(59, 130, 246); // #3B82F6
pub const ACCENT_LIGHT: Color32 = Color32::from_rgb(96, 165, 250); // #60A5FA
pub const ACCENT_BG: Color32 = Color32::from_rgb(23, 38, 62);

pub const DANGER: Color32 = Color32::from_rgb(244, 63, 94); // #F43F5E
pub const DANGER_BG: Color32 = Color32::from_rgb(54, 24, 34);
pub const DANGER_BORDER: Color32 = Color32::from_rgb(152, 46, 67);

pub const WARNING: Color32 = Color32::from_rgb(245, 158, 11); // #F59E0B
pub const WARNING_BG: Color32 = Color32::from_rgb(52, 40, 23);
pub const WARNING_BORDER: Color32 = Color32::from_rgb(146, 98, 24);

pub const SUCCESS: Color32 = Color32::from_rgb(16, 185, 129); // #10B981
pub const SUCCESS_BG: Color32 = Color32::from_rgb(18, 44, 41);
pub const SUCCESS_BORDER: Color32 = Color32::from_rgb(24, 102, 79);

pub const INFO: Color32 = Color32::from_rgb(56, 189, 248); // #38BDF8
pub const INFO_BG: Color32 = Color32::from_rgb(22, 44, 58);
pub const INFO_BORDER: Color32 = Color32::from_rgb(38, 106, 139);

pub const NEUTRAL_BG: Color32 = Color32::from_rgb(31, 40, 53);
pub const NEUTRAL_BORDER: Color32 = Color32::from_rgb(63, 76, 96);

pub fn apply_modern_theme(ctx: &egui::Context) {
    let font_path = r"C:\Windows\Fonts\segoeui.ttf";
    if let Ok(bytes) = std::fs::read(font_path) {
        let mut fonts = egui::FontDefinitions::default();
        fonts
            .font_data
            .insert("segoe_ui".to_owned(), egui::FontData::from_owned(bytes));
        if let Some(family) = fonts.families.get_mut(&FontFamily::Proportional) {
            family.insert(0, "segoe_ui".to_owned());
        }
        if let Some(family) = fonts.families.get_mut(&FontFamily::Monospace) {
            family.insert(0, "segoe_ui".to_owned());
        }
        ctx.set_fonts(fonts);
    }

    let mut style = (*ctx.style()).clone();
    style.spacing.item_spacing = egui::vec2(8.0, 6.0);
    style.spacing.button_padding = egui::vec2(10.0, 5.0);
    style.spacing.window_margin = Margin::same(12.0);
    style.spacing.indent = 14.0;

    style.text_styles.insert(
        TextStyle::Heading,
        FontId::new(18.0, FontFamily::Proportional),
    );
    style
        .text_styles
        .insert(TextStyle::Body, FontId::new(13.5, FontFamily::Proportional));
    style.text_styles.insert(
        TextStyle::Button,
        FontId::new(13.0, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Small,
        FontId::new(11.5, FontFamily::Proportional),
    );
    style.text_styles.insert(
        TextStyle::Monospace,
        FontId::new(12.5, FontFamily::Monospace),
    );

    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG_BASE;
    visuals.window_fill = BG_SURFACE;
    visuals.faint_bg_color = BG_SURFACE;
    visuals.extreme_bg_color = BG_ELEVATED;
    visuals.override_text_color = Some(TEXT_PRIMARY);
    visuals.window_rounding = Rounding::same(8.0);
    visuals.window_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.menu_rounding = Rounding::same(6.0);

    visuals.selection.bg_fill = Color32::from_rgb(35, 62, 102);
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT_LIGHT);

    visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.weak_bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.noninteractive.rounding = Rounding::same(6.0);

    visuals.widgets.inactive.bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.weak_bg_fill = BG_ELEVATED;
    visuals.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, BORDER);
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.rounding = Rounding::same(6.0);

    visuals.widgets.hovered.bg_fill = BG_HOVER;
    visuals.widgets.hovered.weak_bg_fill = BG_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, ACCENT_LIGHT);
    visuals.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.rounding = Rounding::same(6.0);

    visuals.widgets.active.bg_fill = ACCENT;
    visuals.widgets.active.weak_bg_fill = ACCENT;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_LIGHT);
    visuals.widgets.active.fg_stroke = Stroke::new(1.0_f32, Color32::WHITE);
    visuals.widgets.active.rounding = Rounding::same(6.0);

    visuals.widgets.open.bg_fill = BG_HOVER;
    visuals.widgets.open.weak_bg_fill = BG_HOVER;
    visuals.widgets.open.bg_stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.open.rounding = Rounding::same(6.0);

    style.visuals = visuals;
    ctx.set_style(style);
}

pub fn pill_badge(ui: &mut egui::Ui, text: &str, fg: Color32, bg: Color32, border: Color32) {
    egui::Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .rounding(Rounding::same(10.0))
        .inner_margin(Margin::symmetric(8.0, 2.0))
        .show(ui, |ui| {
            ui.label(RichText::new(text).color(fg).small().strong());
        });
}

pub fn kpi_card(
    ui: &mut egui::Ui,
    id_salt: &str,
    title: &str,
    value: &str,
    subtitle: &str,
    accent: Color32,
    alert_active: bool,
) -> egui::Response {
    let (bg, border) = if alert_active {
        if accent == DANGER {
            (DANGER_BG, DANGER_BORDER)
        } else {
            (WARNING_BG, WARNING_BORDER)
        }
    } else {
        (BG_SURFACE, BORDER)
    };

    let inner = egui::Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .rounding(Rounding::same(8.0))
        .inner_margin(Margin::symmetric(12.0, 8.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new(title).color(TEXT_SECONDARY).small());
            });
            ui.label(RichText::new(value).color(accent).size(20.0).strong());
            ui.label(RichText::new(subtitle).color(TEXT_MUTED).small());
        });

    ui.interact(inner.response.rect, ui.id().with(id_salt), egui::Sense::click())
        .on_hover_cursor(egui::CursorIcon::PointingHand)
}

pub fn tab_button(
    ui: &mut egui::Ui,
    active: bool,
    label: &str,
    badge_count: Option<usize>,
    badge_danger: bool,
) -> bool {
    let (bg, border, text_color) = if active {
        (ACCENT_BG, ACCENT, TEXT_PRIMARY)
    } else {
        (BG_SURFACE, BORDER, TEXT_SECONDARY)
    };

    let inner = egui::Frame::none()
        .fill(bg)
        .stroke(Stroke::new(1.0_f32, border))
        .rounding(Rounding::same(8.0))
        .inner_margin(Margin::symmetric(10.0, 5.0))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                ui.label(RichText::new(label).color(text_color).strong());
                if let Some(count) = badge_count.filter(|&c| c > 0) {
                    let (fg, b_bg, b_br) = if badge_danger {
                        (DANGER, DANGER_BG, DANGER_BORDER)
                    } else {
                        (WARNING, WARNING_BG, WARNING_BORDER)
                    };
                    egui::Frame::none()
                        .fill(b_bg)
                        .stroke(Stroke::new(1.0_f32, b_br))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(Margin::symmetric(6.0, 0.0))
                        .show(ui, |ui| {
                            ui.label(RichText::new(count.to_string()).color(fg).small().strong());
                        });
                }
            });
        });

    ui.interact(
        inner.response.rect,
        ui.id().with(("tab_btn", label)),
        egui::Sense::click(),
    )
    .on_hover_cursor(egui::CursorIcon::PointingHand)
    .clicked()
}
