// @ts-check

/** @type {import('@docusaurus/types').Config} */
const config = {
  title: "Kestrel",
  tagline: "Cryptographic algorithm compliance auditing",
  url: "https://kestrel.harekrishnarai.me",
  baseUrl: "/",
  onBrokenLinks: "throw",
  markdown: {
    hooks: {
      onBrokenMarkdownLinks: "warn",
    },
  },
  favicon: "img/favicon.svg",
  organizationName: "harekrishnarai",
  projectName: "kestrel",
  trailingSlash: false,
  presets: [
    [
      "classic",
      {
        docs: {
          sidebarPath: require.resolve("./sidebars.js"),
          routeBasePath: "/",
        },
        blog: false,
        theme: {
          customCss: require.resolve("./src/css/custom.css"),
        },
      },
    ],
  ],
  themeConfig: {
    navbar: {
      title: "Kestrel",
      items: [
        { to: "/", label: "Docs", position: "left" },
        {
          href: "https://github.com/harekrishnarai/kestrel",
          label: "GitHub",
          position: "right",
        },
      ],
    },
    prism: {
      additionalLanguages: ["bash", "yaml"],
    },
  },
};

module.exports = config;
