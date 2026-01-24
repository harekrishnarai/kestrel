/** @type {import('@docusaurus/plugin-content-docs').SidebarsConfig} */
const sidebars = {
  docs: [
    "intro",
    {
      type: "category",
      label: "Getting Started",
      items: ["getting-started/installation", "getting-started/quickstart"],
    },
    {
      type: "category",
      label: "CLI",
      items: ["cli/scan", "cli/cbom-audit"],
    },
    {
      type: "category",
      label: "Outputs",
      items: ["outputs/sarif", "outputs/cbom"],
    },
    {
      type: "category",
      label: "CI/CD",
      items: [
        "ci-cd/overview",
        "ci-cd/integration-guide",
        "ci-cd/filtering-customization",
        "ci-cd/implementation-examples",
        "ci-cd/enterprise-integration",
        "github-actions-fixes",
      ],
    },
  ],
};

module.exports = sidebars;
