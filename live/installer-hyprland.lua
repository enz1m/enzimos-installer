-- SPDX-License-Identifier: MIT
-- Closing the installer ends the compositor.
-- Use scale 1 at startup because missing panel dimensions can make auto scale too large.
hl.monitor({ output = "", mode = "preferred", position = "auto", scale = 1 })
hl.env("XCURSOR_SIZE", "24")
hl.env("HYPRCURSOR_SIZE", "24")
hl.config({
    general = { gaps_in = 0, gaps_out = 0, border_size = 0 },
    decoration = {
        rounding = 22,
        blur = { enabled = false },
        shadow = { enabled = true, range = 40, render_power = 3, color = "rgba(00000070)" },
    },
    animations = { enabled = true },
    misc = {
        disable_hyprland_logo = true,
        -- Kiosk lifecycle belongs to systemd/greetd; no desktop helper dialogs.
        disable_watchdog_warning = true, disable_hyprland_guiutils_check = true, disable_splash_rendering = true, force_default_wallpaper = 0,
        background_color = 0xff15171c,
    },
    ecosystem = { no_update_news = true, no_donation_nag = true },
})
hl.layer_rule({ name = "installer-wallpaper", match = { namespace = "^enzimos-wallpaper$" }, no_anim = true })
hl.window_rule({
    name = "installer-window", match = { class = "^org[.]enzimos[.]Installer$" },
    float = true, center = true, size = "1080 740", decorate = false,
})
-- Use pixel dimensions to retain an integral logical output of at least 1280x800 when possible.
local function kiosk_scale(width, height)
    for _, scale in ipairs({ 2, 1.6, 1.5, 1.25 }) do
        local w, h = width / scale, height / scale
        if w >= 1280 and h >= 800 and w == math.floor(w) and h == math.floor(h) then
            return scale
        end
    end
    return 1
end
hl.on("hyprland.start", function()
    local monitors = hl.get_monitors()
    local monitor = monitors[1]
    if monitor then
        local scale = kiosk_scale(monitor.width, monitor.height)
        for _, m in ipairs(monitors) do
            local s = kiosk_scale(m.width, m.height)
            if s ~= 1 then
                hl.monitor({ output = m.name, mode = "preferred", position = "auto", scale = s })
            end
        end
        local width = math.floor(math.min(1080, monitor.width / scale))
        local height = math.floor(math.min(740, monitor.height / scale))
        hl.window_rule({ name = "installer-window", match = { class = "^org[.]enzimos[.]Installer$" },
            float = true, center = true, size = string.format("%d %d", width, height), decorate = false })
    end
    hl.exec_cmd("/usr/bin/enzimos-wallpaper 15171c fill /usr/share/enzimos-desktop/assets/wallpapers/enzimos-graphite-dark.webp fade")
    hl.exec_cmd("/usr/bin/enzimos-installer-ui $ENZIMOS_INSTALLER_ARGS; \"${ENZUI_HYPR_CONTROL_BIN:-hyprctl}\" dispatch 'hl.dsp.exit()'")
end)
