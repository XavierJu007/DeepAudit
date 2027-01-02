import { act, cleanup, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import i18n from "@/i18n";
import { StageBaselineView } from "../components/StageBaselineView";
import {
	BaselineSummarySection,
	type BaselineSummarySectionProps,
} from "../components/stage-baseline/BaselineSummarySection";
import {
	deriveQualityPerfBaseline,
	type QualityPerfBaselineSummary,
} from "../components/stage-baseline/baselineSelectors";
import { task } from "./fixtures";

const BASE_SUMMARY_PROPS: BaselineSummarySectionProps = {
	isBaselineRunning: false,
	filesScanned: 120,
	sandboxLabel: "离线静态分析",
	stackTags: ["python", "fastapi"],
	entrypointsTotal: 14,
	entrypointDirCount: 3,
	dangerousOpsTotal: 7,
	dangerousOpCategories: 2,
	totalSignalHits: 19,
	signalRulesCount: 6,
	multiHopChainsCount: 1,
	codeStats: null,
	topCodeLanguages: [],
};

beforeEach(async () => {
	await act(() => i18n.changeLanguage("zh"));
});

afterEach(async () => {
	cleanup();
	await act(() => i18n.changeLanguage("zh"));
});

describe("deriveQualityPerfBaseline", () => {
	it("returns null on absent, empty, or all-zero baseline payloads", () => {
		expect(deriveQualityPerfBaseline(null, null)).toBeNull();
		expect(deriveQualityPerfBaseline({}, {})).toBeNull();
		expect(
			deriveQualityPerfBaseline(null, {
				performance_hotspots: {
					hotspots: {},
					metrics_summary: {
						n_plus_one_count: 0,
						blocking_async_count: 0,
						sql_orm_count: 0,
						redos_count: 0,
						quadratic_count: 0,
						total_findings: 0,
					},
				},
				quality_hotspots: {
					hotspots: {},
					metrics_summary: {
						clone_cluster_count: 0,
						circular_dependency_count: 0,
						architecture_smell_count: 0,
						max_cyclomatic_complexity: 0,
						max_cognitive_complexity: 0,
						total_findings: 0,
					},
				},
			}),
		).toBeNull();
	});

	it("stays quiet when auditDomain is explicitly security", () => {
		const repoStats = {
			performance_hotspots: {
				metrics_summary: { n_plus_one_count: 4, blocking_async_count: 2 },
			},
			quality_hotspots: {
				metrics_summary: {
					clone_cluster_count: 3,
					circular_dependency_count: 1,
				},
			},
		};
		expect(deriveQualityPerfBaseline(null, repoStats, "security")).toBeNull();
		expect(
			deriveQualityPerfBaseline(null, repoStats, "  SECURITY  "),
		).toBeNull();
		expect(deriveQualityPerfBaseline(null, repoStats, "all")).not.toBeNull();
		expect(
			deriveQualityPerfBaseline(null, repoStats, "security+quality"),
		).not.toBeNull();
	});

	it("extracts explicit performance and quality counts from repo_stats", () => {
		const summary = deriveQualityPerfBaseline(null, {
			performance_hotspots: {
				hotspots: { "app/api.py": 90.2, "app/repo.py": 64.5 },
				metrics_summary: {
					total_findings: 12,
					n_plus_one_count: 4,
					blocking_async_count: 2,
					sql_orm_count: 3,
					redos_count: 1,
					quadratic_count: 2,
				},
			},
			quality_hotspots: {
				hotspots: { "app/service.py": 78.0 },
				metrics_summary: {
					total_findings: 11,
					clone_cluster_count: 3,
					circular_dependency_count: 2,
					architecture_smell_count: 5,
					max_cyclomatic_complexity: 21,
					max_cognitive_complexity: 29,
				},
			},
		});

		expect(summary).toEqual({
			nPlusOneCount: 4,
			blockingAsyncCount: 2,
			sqlOrmCount: 3,
			redosCount: 1,
			quadraticCount: 2,
			performanceTotal: 12,
			performanceHotspotFiles: 2,
			cloneClusterCount: 3,
			circularDependencyCount: 2,
			architectureSmellCount: 5,
			maxCyclomaticComplexity: 21,
			maxCognitiveComplexity: 29,
			qualityTotal: 11,
			qualityHotspotFiles: 1,
			hasPerformanceData: true,
			hasQualityData: true,
		});
	});

	it("falls back to recon_model and attack_surface_summary and by_category sums", () => {
		const fromRecon = deriveQualityPerfBaseline(null, {
			recon_model: {
				performance_hotspots: {
					metrics_summary: {
						n_plus_one_count: 1,
						by_category: {
							sql_orm: 2,
							unbounded_query: 1,
							other_perf: 9,
						},
					},
				},
			},
		});
		expect(fromRecon?.hasPerformanceData).toBe(true);
		expect(fromRecon?.hasQualityData).toBe(false);
		expect(fromRecon?.nPlusOneCount).toBe(1);
		expect(fromRecon?.sqlOrmCount).toBe(3);

		const fromAttackSummary = deriveQualityPerfBaseline(
			{
				recon_model: {
					quality_hotspots: {
						metrics_summary: {
							clone_cluster_count: 2,
							by_category: {
								layer_inversion: 2,
								god_module: 1,
								missing_timeout: 1,
								silent_exception: 3,
								unrelated: 8,
							},
						},
					},
				},
			},
			null,
		);
		expect(fromAttackSummary?.hasPerformanceData).toBe(false);
		expect(fromAttackSummary?.hasQualityData).toBe(true);
		expect(fromAttackSummary?.cloneClusterCount).toBe(2);
		expect(fromAttackSummary?.architectureSmellCount).toBe(7);
	});

	it("prefers explicit sql_orm_count and architecture_smell_count over by_category and ignores invalid numbers", () => {
		const summary = deriveQualityPerfBaseline(null, {
			performance_hotspots: {
				hotspots: { "a.py": -1, "b.py": Number.NaN, "c.py": 50 },
				metrics_summary: {
					n_plus_one_count: -3,
					blocking_async_count: Number.POSITIVE_INFINITY,
					sql_orm_count: 2.9,
					by_category: { sql_orm: 99 },
				},
			},
			quality_hotspots: {
				metrics_summary: {
					architecture_smell_count: 4,
					by_category: { architecture_smell: 50, god_module: 20 },
				},
			},
		});

		expect(summary?.nPlusOneCount).toBe(0);
		expect(summary?.blockingAsyncCount).toBe(0);
		expect(summary?.sqlOrmCount).toBe(2);
		expect(summary?.performanceHotspotFiles).toBe(1);
		expect(summary?.architectureSmellCount).toBe(4);
	});
});

describe("BaselineSummarySection — Quality & Performance strip", () => {
	it("hides the strip when qualityPerfMetrics is absent or null and on security-only StageBaselineView", () => {
		const { container, rerender } = render(
			<BaselineSummarySection {...BASE_SUMMARY_PROPS} />,
		);
		expect(container.querySelector("[data-quality-perf-strip]")).toBeNull();

		rerender(
			<BaselineSummarySection
				{...BASE_SUMMARY_PROPS}
				qualityPerfMetrics={null}
			/>,
		);
		expect(container.querySelector("[data-quality-perf-strip]")).toBeNull();

		rerender(
			<StageBaselineView
				task={task({ repo_stats: null, attack_surface_summary: null })}
				signals={[]}
				slices={[]}
			/>,
		);
		expect(container.querySelector("[data-quality-perf-strip]")).toBeNull();
	});

	it("renders all quality and performance baseline metrics cleanly in zh and en without hardcoded palette colors", async () => {
		const metrics: QualityPerfBaselineSummary = {
			nPlusOneCount: 4,
			blockingAsyncCount: 2,
			sqlOrmCount: 3,
			redosCount: 1,
			quadraticCount: 2,
			performanceTotal: 12,
			performanceHotspotFiles: 2,
			cloneClusterCount: 3,
			circularDependencyCount: 2,
			architectureSmellCount: 5,
			maxCyclomaticComplexity: 21,
			maxCognitiveComplexity: 29,
			qualityTotal: 11,
			qualityHotspotFiles: 1,
			hasPerformanceData: true,
			hasQualityData: true,
		};

		const { container } = render(
			<BaselineSummarySection
				{...BASE_SUMMARY_PROPS}
				qualityPerfMetrics={metrics}
			/>,
		);

		const strip = screen.getByRole("region", { name: "质量与性能基线" });
		expect(strip).toHaveAttribute("data-quality-perf-strip");

		const perfGroup = strip.querySelector(
			'[data-qp-group="performance"]',
		) as HTMLElement;
		expect(perfGroup).not.toBeNull();
		expect(within(perfGroup).getByText("N+1 4")).toBeVisible();
		expect(within(perfGroup).getByText("异步阻塞 2")).toBeVisible();
		expect(within(perfGroup).getByText("SQL/ORM 3")).toBeVisible();
		expect(within(perfGroup).getByText("ReDoS 1")).toBeVisible();
		expect(within(perfGroup).getByText("O(N²) 2")).toBeVisible();

		const qualGroup = strip.querySelector(
			'[data-qp-group="quality"]',
		) as HTMLElement;
		expect(qualGroup).not.toBeNull();
		expect(within(qualGroup).getByText("克隆簇 3")).toBeVisible();
		expect(within(qualGroup).getByText("循环依赖 2")).toBeVisible();
		expect(within(qualGroup).getByText("架构异味 5")).toBeVisible();
		expect(within(qualGroup).getByText("最大 CC 21")).toBeVisible();
		expect(within(qualGroup).getByText("最大认知 29")).toBeVisible();

		// Ensure 4-theme compatibility: no hardcoded Tailwind palette classes inside the strip.
		const stripHtml = strip.outerHTML;
		expect(stripHtml).not.toMatch(
			/\b(?:bg|text|border)-(?:amber|slate|zinc|gray|red|green|blue|white|black)\b/,
		);
		expect(container.querySelectorAll("[data-qp-metric]")).toHaveLength(10);

		// EN locale check
		await act(() => i18n.changeLanguage("en"));
		expect(within(perfGroup).getByText("N+1 4")).toBeVisible();
		expect(within(perfGroup).getByText("Blocking async 2")).toBeVisible();
		expect(within(qualGroup).getByText("3 clone clusters")).toBeVisible();
		expect(within(qualGroup).getByText("2 cycles")).toBeVisible();
		expect(within(qualGroup).getByText("Max CC 21")).toBeVisible();
		expect(within(qualGroup).getByText("Max Cog 29")).toBeVisible();
	});

	it("renders only the populated domain group and suppresses zero-valued metrics", () => {
		const perfOnly: QualityPerfBaselineSummary = {
			nPlusOneCount: 3,
			blockingAsyncCount: 0,
			sqlOrmCount: 0,
			redosCount: 0,
			quadraticCount: 0,
			performanceTotal: 3,
			performanceHotspotFiles: 1,
			cloneClusterCount: 0,
			circularDependencyCount: 0,
			architectureSmellCount: 0,
			maxCyclomaticComplexity: 0,
			maxCognitiveComplexity: 0,
			qualityTotal: 0,
			qualityHotspotFiles: 0,
			hasPerformanceData: true,
			hasQualityData: false,
		};

		const { container, rerender } = render(
			<BaselineSummarySection
				{...BASE_SUMMARY_PROPS}
				qualityPerfMetrics={perfOnly}
			/>,
		);
		expect(
			container.querySelector('[data-qp-group="performance"]'),
		).not.toBeNull();
		expect(container.querySelector('[data-qp-group="quality"]')).toBeNull();
		expect(
			container.querySelector('[data-qp-metric="n_plus_one"]'),
		).not.toBeNull();
		expect(
			container.querySelector('[data-qp-metric="blocking_async"]'),
		).toBeNull();
		expect(container.querySelector('[data-qp-metric="sql_orm"]')).toBeNull();

		const fallbackQuality: QualityPerfBaselineSummary = {
			...perfOnly,
			nPlusOneCount: 0,
			performanceTotal: 0,
			performanceHotspotFiles: 0,
			hasPerformanceData: false,
			qualityTotal: 6,
			qualityHotspotFiles: 2,
			hasQualityData: true,
		};
		rerender(
			<BaselineSummarySection
				{...BASE_SUMMARY_PROPS}
				qualityPerfMetrics={fallbackQuality}
			/>,
		);
		expect(container.querySelector('[data-qp-group="performance"]')).toBeNull();
		const qualGroup = container.querySelector(
			'[data-qp-group="quality"]',
		) as HTMLElement;
		expect(qualGroup).not.toBeNull();
		expect(within(qualGroup).getByText("6 项热点")).toBeVisible();
	});
});
