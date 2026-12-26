package ghidrassistmcp.tools;

import ghidra.program.model.pcode.HighVariable;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.program.model.pcode.Varnode;

/** Base + byte displacement + optional scaled index. Never walk across a dereference. */
record PointerExpression(Varnode base, long offset, long stride, Varnode index) {
    static PointerExpression trace(Varnode node, HighVariable stop) {
        long offset = 0;
        long stride = 0;
        Varnode index = null;
        for (int depth = 0; depth < 24; depth++) {
            if (stop != null && node.getHigh() == stop) break;
            PcodeOp op = node.getDef();
            if (op == null) break;
            int code = op.getOpcode();
            if (code == PcodeOp.COPY || code == PcodeOp.CAST) {
                node = op.getInput(0);
                continue;
            }
            if (code != PcodeOp.PTRADD && code != PcodeOp.PTRSUB &&
                    code != PcodeOp.INT_ADD && code != PcodeOp.INT_SUB) break;
            Varnode left = op.getInput(0);
            Varnode right = op.getInput(1);
            long scale = code == PcodeOp.PTRADD ? op.getInput(2).getOffset() : code == PcodeOp.INT_SUB ? -1 : 1;
            if (right.isConstant()) {
                int shift = Math.max(0, 64 - right.getSize() * 8);
                offset += ((right.getOffset() << shift) >> shift) * scale;
            } else if (code == PcodeOp.INT_ADD && left.isConstant()) {
                offset += left.getOffset();
                left = right;
            } else if (index == null && scale > 0 && code != PcodeOp.PTRSUB) {
                index = RecoveryTool.unwrap(right);
                stride = scale;
                if (index.getDef() != null && index.getDef().getOpcode() == PcodeOp.INT_ZEXT) {
                    index = index.getDef().getInput(0);
                }
                PcodeOp mul = index.getDef();
                if (mul != null && mul.getNumInputs() == 2 && mul.getInput(1).isConstant()) {
                    long n = mul.getInput(1).getOffset();
                    if (mul.getOpcode() == PcodeOp.INT_MULT || (mul.getOpcode() == PcodeOp.INT_LEFT && n < 32)) {
                        stride *= mul.getOpcode() == PcodeOp.INT_MULT ? n : 1L << n;
                        index = mul.getInput(0);
                    }
                }
            } else break;
            node = left;
        }
        return new PointerExpression(node, offset, stride, index);
    }
}
