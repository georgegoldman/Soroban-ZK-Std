import React from "react";
import { act, fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom";
import { TocSidebar } from "@/components/TocSidebar";

class MockIntersectionObserver {
  observe = jest.fn();
  disconnect = jest.fn();
  unobserve = jest.fn();

  constructor(_callback: IntersectionObserverCallback) {}
}

describe("TocSidebar", () => {
  beforeEach(() => {
    jest.useFakeTimers();
    window.history.replaceState(null, "", "/");
    Object.defineProperty(window, "IntersectionObserver", {
      configurable: true,
      value: MockIntersectionObserver,
    });
  });

  afterEach(() => {
    jest.runOnlyPendingTimers();
    jest.useRealTimers();
  });

  it("renders h2 and h3 headings with nested h3 styling", () => {
    render(
      <main>
        <h2 id="overview">Overview</h2>
        <h3 id="details">Details</h3>
        <TocSidebar />
      </main>
    );

    act(() => {
      jest.advanceTimersByTime(100);
    });

    expect(screen.getByRole("link", { name: "Overview" })).toHaveClass("pl-4");
    expect(screen.getByRole("link", { name: "Details" })).toHaveClass("pl-8");
  });

  it("renders nothing when the page has no headings", () => {
    const { container } = render(
      <main>
        <p>No headings</p>
        <TocSidebar />
      </main>
    );

    act(() => {
      jest.advanceTimersByTime(100);
    });

    expect(container.querySelector("aside")).not.toBeInTheDocument();
  });

  it("updates the hash when a heading link is clicked", () => {
    render(
      <main>
        <h2 id="overview">Overview</h2>
        <TocSidebar />
      </main>
    );

    act(() => {
      jest.advanceTimersByTime(100);
    });

    fireEvent.click(screen.getByRole("link", { name: "Overview" }));

    expect(window.location.hash).toBe("#overview");
  });
});
