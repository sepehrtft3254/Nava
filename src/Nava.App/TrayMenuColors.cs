namespace Nava.App;

internal sealed class TrayMenuColors : System.Windows.Forms.ProfessionalColorTable
{
    private static readonly System.Drawing.Color Surface = System.Drawing.Color.FromArgb(21, 28, 39);
    private static readonly System.Drawing.Color Hover = System.Drawing.Color.FromArgb(32, 51, 47);
    private static readonly System.Drawing.Color Stroke = System.Drawing.Color.FromArgb(52, 72, 68);
    public override System.Drawing.Color ToolStripDropDownBackground => Surface;
    public override System.Drawing.Color ImageMarginGradientBegin => Surface;
    public override System.Drawing.Color ImageMarginGradientMiddle => Surface;
    public override System.Drawing.Color ImageMarginGradientEnd => Surface;
    public override System.Drawing.Color MenuItemSelected => Hover;
    public override System.Drawing.Color MenuItemBorder => Stroke;
    public override System.Drawing.Color MenuBorder => Stroke;
    public override System.Drawing.Color SeparatorDark => Stroke;
    public override System.Drawing.Color SeparatorLight => Surface;
}
