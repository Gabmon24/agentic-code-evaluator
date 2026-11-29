"""
Cyclomatic and Cognitive Complexity Analyzer using Python's AST.
Calculates decision points, nesting depth, and code structure metrics.
"""

import ast
from core.models import ComplexityMetrics


class ComplexityVisitor(ast.NodeVisitor):
    def __init__(self):
        self.cyclomatic_complexity = 1
        self.max_nesting_depth = 0
        self.current_depth = 0
        self.function_count = 0
        self.class_count = 0

    def _enter_block(self):
        self.current_depth += 1
        if self.current_depth > self.max_nesting_depth:
            self.max_nesting_depth = self.current_depth

    def _exit_block(self):
        self.current_depth = max(0, self.current_depth - 1)

    def visit_FunctionDef(self, node):
        self.function_count += 1
        self._enter_block()
        self.generic_visit(node)
        self._exit_block()

    def visit_AsyncFunctionDef(self, node):
        self.function_count += 1
        self._enter_block()
        self.generic_visit(node)
        self._exit_block()

    def visit_ClassDef(self, node):
        self.class_count += 1
        self._enter_block()
        self.generic_visit(node)
        self._exit_block()

    def visit_If(self, node):
        self.cyclomatic_complexity += 1
        self._enter_block()
        self.generic_visit(node)
        self._exit_block()

    def visit_IfExp(self, node):  # Ternary expression: x if cond else y
        self.cyclomatic_complexity += 1
        self.generic_visit(node)

    def visit_For(self, node):
        self.cyclomatic_complexity += 1
        self._enter_block()
        self.generic_visit(node)
        self._exit_block()

    def visit_AsyncFor(self, node):
        self.cyclomatic_complexity += 1
        self._enter_block()
        self.generic_visit(node)
        self._exit_block()

    def visit_While(self, node):
        self.cyclomatic_complexity += 1
        self._enter_block()
        self.generic_visit(node)
        self._exit_block()

    def visit_ExceptHandler(self, node):
        self.cyclomatic_complexity += 1
        self._enter_block()
        self.generic_visit(node)
        self._exit_block()

    def visit_BoolOp(self, node):
        # Each 'and' or 'or' adds an extra conditional branch
        self.cyclomatic_complexity += len(node.values) - 1
        self.generic_visit(node)

    def visit_With(self, node):
        self._enter_block()
        self.generic_visit(node)
        self._exit_block()

    def visit_AsyncWith(self, node):
        self._enter_block()
        self.generic_visit(node)
        self._exit_block()


def compute_complexity(source_code: str, tree: ast.AST) -> ComplexityMetrics:
    """Computes full complexity metrics for a given source code string and its AST."""
    lines = source_code.splitlines()
    total_lines = len(lines)
    blank_lines = sum(1 for line in lines if not line.strip())
    comment_lines = sum(1 for line in lines if line.strip().startswith("#"))

    visitor = ComplexityVisitor()
    visitor.visit(tree)

    return ComplexityMetrics(
        total_lines_of_code=total_lines,
        blank_lines=blank_lines,
        comment_lines=comment_lines,
        cyclomatic_complexity=visitor.cyclomatic_complexity,
        max_nesting_depth=visitor.max_nesting_depth,
        function_count=visitor.function_count,
        class_count=visitor.class_count,
    )
