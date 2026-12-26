import robots from "@/app/robots";

describe("robots metadata", () => {
  it("allows indexing and points crawlers to the sitemap", () => {
    expect(robots()).toEqual({
      rules: {
        userAgent: "*",
        allow: "/",
      },
      sitemap: "https://soroban-zk-std.dev/sitemap.xml",
    });
  });
});
