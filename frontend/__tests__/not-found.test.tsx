import React from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import "@testing-library/jest-dom";
import { usePathname } from "next/navigation";
import NotFound from "@/app/not-found";
import { navigation } from "@/lib/navigation";

jest.mock("next/navigation", () => ({
  usePathname: jest.fn(),
}));

const mockedUsePathname = usePathname as jest.MockedFunction<typeof usePathname>;

describe("NotFound page", () => {
  beforeEach(() => {
    mockedUsePathname.mockReset();
  });

  it("renders links to all top-level doc sections", () => {
    mockedUsePathname.mockReturnValue("/docs/unknown-page");

    render(<NotFound />);

    for (const section of navigation) {
      const expectedHref = section.href ?? section.children?.[0]?.href;
      expect(expectedHref).toBeDefined();
      const link = screen.getByRole("link", {
        name: new RegExp(section.title, "i"),
      });
      expect(link).toHaveAttribute("href", expectedHref);
    }
  });

  it("pre-fills the search box with the missing path's last segment and shows matching suggestions", () => {
    mockedUsePathname.mockReturnValue("/docs/legacy/poseidon2");

    render(<NotFound />);

    const searchInput = screen.getByRole("searchbox", {
      name: "Search documentation",
    });
    expect(searchInput).toHaveValue("poseidon2");

    const suggestionLink = screen.getByRole("link", {
      name: /Poseidon2/i,
    });
    expect(suggestionLink).toHaveAttribute("href", "/docs/poseidon2");
  });

  it("updates suggestions when the user types and shows an empty state when nothing matches", () => {
    mockedUsePathname.mockReturnValue("/does-not-exist");

    render(<NotFound />);

    const searchInput = screen.getByRole("searchbox", {
      name: "Search documentation",
    });
    expect(searchInput).toHaveValue("does-not-exist");
    expect(
      screen.getByText(/No matching docs found for/i)
    ).toBeInTheDocument();

    fireEvent.change(searchInput, { target: { value: "groth16" } });
    expect(
      screen.getByRole("link", { name: /Groth16 Verifier/i })
    ).toHaveAttribute("href", "/docs/groth16-verifier-guide");
  });
});
