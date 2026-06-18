import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { flushPromises, mount } from "@vue/test-utils";
import TurnstileChallenge from "~/components/TurnstileChallenge.vue";
import StatusIcon from "~/components/StatusIcon.vue";

// Provide a fake Turnstile API so onMounted's render path resolves without a real script.
beforeEach(() => {
  const api = {
    render: vi.fn().mockReturnValue("widget-1"),
    reset: vi.fn(),
    remove: vi.fn(),
  };
  vi.stubGlobal("turnstile", api);
});

afterEach(() => {
  vi.unstubAllGlobals();
});

function mountChallenge(props: { sitekey: string | null; failed?: boolean }) {
  return mount(TurnstileChallenge, {
    props,
    global: { components: { StatusIcon } },
  });
}

describe("TurnstileChallenge", () => {
  it("renders the challenge prompt (role=status) in the `challenge` state", () => {
    const wrapper = mountChallenge({ sitekey: "0xKEY", failed: false });
    expect(wrapper.find('[role="status"]').exists()).toBe(true);
    expect(wrapper.text()).toContain("challenge.prompt");
    expect(wrapper.find('[role="alert"]').exists()).toBe(false);
  });

  it("shows a role=alert retry message in the `challenge_failed` state (stays visible)", () => {
    const wrapper = mountChallenge({ sitekey: "0xKEY", failed: true });
    const alert = wrapper.find('[role="alert"]');
    expect(alert.exists()).toBe(true);
    expect(alert.text()).toContain("challenge.failed");
  });

  it("exposes a focusable challenge region (focus is moved here on entry)", () => {
    const wrapper = mountChallenge({ sitekey: "0xKEY", failed: false });
    expect(wrapper.find("section[tabindex='-1']").exists()).toBe(true);
  });

  it("emits `token` when the Turnstile callback fires (so the parent can resubmit)", async () => {
    const api = (globalThis as unknown as { turnstile: { render: ReturnType<typeof vi.fn> } }).turnstile;
    const wrapper = mountChallenge({ sitekey: "0xKEY", failed: false });
    // The widget renders after the (async) script-ensure microtask resolves.
    await flushPromises();
    expect(api.render).toHaveBeenCalled();
    const opts = api.render.mock.calls[0]?.[1] as { callback: (t: string) => void };
    opts.callback("tok-xyz");
    expect(wrapper.emitted("token")?.[0]?.[0]).toBe("tok-xyz");
  });
});
