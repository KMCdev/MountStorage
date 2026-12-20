# make-icon.ps1 - regenerates the gdrive_manager app icon assets.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File tools\make-icon.ps1
# Writes assets\icon.png (256x256), assets\icon.ico (7 PNG frames), assets\icon_256.rgba (256*256*4 bytes),
# and assets\icon_32.rgba (32*32*4 bytes, for the notification-area tray icon).
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$root = Split-Path -Parent $PSScriptRoot
$assets = Join-Path $root 'assets'
New-Item -ItemType Directory -Force -Path $assets | Out-Null

function New-Color([string]$hex) { return [System.Drawing.ColorTranslator]::FromHtml($hex) }
function New-Brush([string]$hex) { return (New-Object System.Drawing.SolidBrush -ArgumentList (New-Color $hex)) }

# Inward normal shift (length $thick) of the line through $p -> $q, toward $c.
function Get-InwardShift([System.Drawing.PointF]$p, [System.Drawing.PointF]$q, [System.Drawing.PointF]$c, [double]$thick) {
    $dx = [double]$q.X - [double]$p.X
    $dy = [double]$q.Y - [double]$p.Y
    $len2 = $dx * $dx + $dy * $dy
    $t = ((([double]$c.X - [double]$p.X) * $dx) + (([double]$c.Y - [double]$p.Y) * $dy)) / $len2
    $px = [double]$p.X + $t * $dx
    $py = [double]$p.Y + $t * $dy
    $nx = [double]$c.X - $px
    $ny = [double]$c.Y - $py
    $nl = [Math]::Sqrt($nx * $nx + $ny * $ny)
    if ($nl -lt 1e-9) { throw 'degenerate side: centroid lies on the line' }
    return [System.Drawing.PointF]::new([float]($nx / $nl * $thick), [float]($ny / $nl * $thick))
}

function Get-Band([System.Drawing.PointF]$p, [System.Drawing.PointF]$q, [System.Drawing.PointF]$shift) {
    $p2 = [System.Drawing.PointF]::new([float]($p.X + $shift.X), [float]($p.Y + $shift.Y))
    $q2 = [System.Drawing.PointF]::new([float]($q.X + $shift.X), [float]($q.Y + $shift.Y))
    return [System.Drawing.PointF[]]@($p, $q, $q2, $p2)
}

# ---------------------------------------------------------------- master 256x256 ARGB bitmap
$bmp = New-Object System.Drawing.Bitmap -ArgumentList 256, 256, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
$g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
$g.Clear([System.Drawing.Color]::Transparent)

# Rounded square (20,20)-(236,236), radius 46, fill #1F2A37, 3px border #33465C.
$r = 46
$x0 = 20; $y0 = 20; $x1 = 236; $y1 = 236
$d = $r * 2
$rectPath = New-Object System.Drawing.Drawing2D.GraphicsPath
$rectPath.AddArc($x0, $y0, $d, $d, 180, 90)
$rectPath.AddArc(($x1 - $d), $y0, $d, $d, 270, 90)
$rectPath.AddArc(($x1 - $d), ($y1 - $d), $d, $d, 0, 90)
$rectPath.AddArc($x0, ($y1 - $d), $d, $d, 90, 90)
$rectPath.CloseFigure()
$fillBrush = New-Brush '#1F2A37'
$g.FillPath($fillBrush, $rectPath)
$borderPen = New-Object System.Drawing.Pen -ArgumentList (New-Color '#33465C'), ([float]3)
$borderPen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
$g.DrawPath($borderPen, $rectPath)

# Tricolor triangle: outer vertices A, B, C; each side is a 32px inward band (parallelogram).
$A = [System.Drawing.PointF]::new([float]128, [float]52)
$B = [System.Drawing.PointF]::new([float]34, [float]222)
$C = [System.Drawing.PointF]::new([float]222, [float]222)
$cen = [System.Drawing.PointF]::new([float]128, [float]165)
$thick = 32.0

$bandAB = Get-Band $A $B (Get-InwardShift $A $B $cen $thick)   # yellow, left side
$bandAC = Get-Band $A $C (Get-InwardShift $A $C $cen $thick)   # green, right side
$bandBC = Get-Band $B $C (Get-InwardShift $B $C $cen $thick)   # blue, bottom side

$triPath = New-Object System.Drawing.Drawing2D.GraphicsPath
$triPath.AddPolygon([System.Drawing.PointF[]]@($A, $B, $C))

# Split the corner overlaps along the segments from each vertex to the centroid.
$clipGreen = New-Object System.Drawing.Drawing2D.GraphicsPath
$clipGreen.AddPolygon([System.Drawing.PointF[]]@($A, $C, $cen))
$clipBlue = New-Object System.Drawing.Drawing2D.GraphicsPath
$clipBlue.AddPolygon([System.Drawing.PointF[]]@($B, $C, $cen))

$yellowBrush = New-Brush '#FBBC04'
$greenBrush = New-Brush '#34A853'
$blueBrush = New-Brush '#4285F4'

$g.SetClip($triPath)
$g.FillPolygon($yellowBrush, [System.Drawing.PointF[]]$bandAB)
$g.SetClip($clipGreen)
$g.FillPolygon($greenBrush, [System.Drawing.PointF[]]$bandAC)
$g.SetClip($clipBlue)
$g.FillPolygon($blueBrush, [System.Drawing.PointF[]]$bandBC)
$g.ResetClip()
$g.Dispose()

# ---------------------------------------------------------------- icon.png (256x256)
$pngPath = Join-Path $assets 'icon.png'
$bmp.Save($pngPath, [System.Drawing.Imaging.ImageFormat]::Png)

# ---------------------------------------------------------------- icon_256.rgba (raw RGBA, BGRA -> RGBA, stride aware)
$rgba = New-Object byte[] (256 * 256 * 4)
$rect = New-Object System.Drawing.Rectangle -ArgumentList 0, 0, 256, 256
$locked = $bmp.LockBits($rect, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
try {
    $stride = $locked.Stride
    $raw = New-Object byte[] ([Math]::Abs($stride) * 256)
    [System.Runtime.InteropServices.Marshal]::Copy($locked.Scan0, $raw, 0, $raw.Length)
} finally {
    $bmp.UnlockBits($locked)
}
$o = 0
$absStride = [Math]::Abs($stride)
for ($y = 0; $y -lt 256; $y++) {
    $row = $y * $absStride
    for ($x = 0; $x -lt 256; $x++) {
        $i = $row + $x * 4
        $rgba[$o] = $raw[$i + 2]
        $rgba[$o + 1] = $raw[$i + 1]
        $rgba[$o + 2] = $raw[$i]
        $rgba[$o + 3] = $raw[$i + 3]
        $o += 4
    }
}
$rgbaPath = Join-Path $assets 'icon_256.rgba'
[System.IO.File]::WriteAllBytes($rgbaPath, $rgba)

# ---------------------------------------------------------------- icon.ico (PNG frames: 16,24,32,48,64,128,256)
function Resize-Frame([System.Drawing.Bitmap]$src, [int]$w, [int]$h) {
    $dst = New-Object System.Drawing.Bitmap -ArgumentList $w, $h, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $dg = [System.Drawing.Graphics]::FromImage($dst)
    $dg.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $dg.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $dg.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::HighQuality
    $dg.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
    $dg.Clear([System.Drawing.Color]::Transparent)
    $attrs = New-Object System.Drawing.Imaging.ImageAttributes
    $attrs.SetWrapMode([System.Drawing.Drawing2D.WrapMode]::TileFlipXY)
    $destRect = New-Object System.Drawing.Rectangle -ArgumentList 0, 0, $w, $h
    $dg.DrawImage($src, $destRect, 0, 0, $src.Width, $src.Height, [System.Drawing.GraphicsUnit]::Pixel, $attrs)
    $dg.Dispose()
    $attrs.Dispose()
    return $dst
}

$sizes = @(16, 24, 32, 48, 64, 128, 256)
$frames = New-Object System.Collections.ArrayList
foreach ($s in $sizes) {
    if ($s -eq 256) {
        $frame = $bmp
    } else {
        $frame = Resize-Frame $bmp $s $s
    }
    $ms = New-Object System.IO.MemoryStream
    $frame.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    [void]$frames.Add(@($s, $ms.ToArray()))
    $ms.Dispose()
    if ($s -ne 256) { $frame.Dispose() }
}

$icoPath = Join-Path $assets 'icon.ico'
$fs = [System.IO.File]::Create($icoPath)
$bw = New-Object System.IO.BinaryWriter -ArgumentList $fs
try {
    $bw.Write([uint16]0)                 # reserved
    $bw.Write([uint16]1)                 # type: icon
    $bw.Write([uint16]$frames.Count)     # image count
    $offset = 6 + 16 * $frames.Count
    foreach ($f in $frames) {
        $s = [int]$f[0]
        $data = [byte[]]$f[1]
        $dim = if ($s -ge 256) { [byte]0 } else { [byte]$s }
        $bw.Write($dim)                  # width (0 = 256)
        $bw.Write($dim)                  # height (0 = 256)
        $bw.Write([byte]0)               # color count
        $bw.Write([byte]0)               # reserved
        $bw.Write([uint16]1)             # planes
        $bw.Write([uint16]32)            # bit count
        $bw.Write([uint32]$data.Length)  # bytes in resource
        $bw.Write([uint32]$offset)       # image offset
        $offset += $data.Length
    }
    foreach ($f in $frames) {
        $bw.Write([byte[]]$f[1])
    }
} finally {
    $bw.Dispose()
    $fs.Dispose()
}

# ---------------------------------------------------------------- icon_32.rgba (32x32 raw RGBA for the tray icon, BGRA -> RGBA, stride aware)
$bmp32 = Resize-Frame $bmp 32 32
$rgba32 = New-Object byte[] (32 * 32 * 4)
$rect32 = New-Object System.Drawing.Rectangle -ArgumentList 0, 0, 32, 32
$locked32 = $bmp32.LockBits($rect32, [System.Drawing.Imaging.ImageLockMode]::ReadOnly, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
try {
    $stride32 = $locked32.Stride
    $raw32 = New-Object byte[] ([Math]::Abs($stride32) * 32)
    [System.Runtime.InteropServices.Marshal]::Copy($locked32.Scan0, $raw32, 0, $raw32.Length)
} finally {
    $bmp32.UnlockBits($locked32)
}
$bmp32.Dispose()
$o32 = 0
$absStride32 = [Math]::Abs($stride32)
for ($y = 0; $y -lt 32; $y++) {
    $row = $y * $absStride32
    for ($x = 0; $x -lt 32; $x++) {
        $i = $row + $x * 4
        $rgba32[$o32] = $raw32[$i + 2]
        $rgba32[$o32 + 1] = $raw32[$i + 1]
        $rgba32[$o32 + 2] = $raw32[$i]
        $rgba32[$o32 + 3] = $raw32[$i + 3]
        $o32 += 4
    }
}
$rgba32Path = Join-Path $assets 'icon_32.rgba'
[System.IO.File]::WriteAllBytes($rgba32Path, $rgba32)
$bmp.Dispose()

# ---------------------------------------------------------------- summary
$pngLen = (Get-Item $pngPath).Length
$icoLen = (Get-Item $icoPath).Length
$rgbaLen = (Get-Item $rgbaPath).Length
$rgba32Len = (Get-Item $rgba32Path).Length
Write-Output ("icon.png       : {0} bytes (256x256)" -f $pngLen)
Write-Output ("icon.ico       : {0} bytes ({1} PNG entries: {2})" -f $icoLen, $frames.Count, ($sizes -join ','))
Write-Output ("icon_256.rgba  : {0} bytes (expected 262144: {1})" -f $rgbaLen, ($rgbaLen -eq 262144))
Write-Output ("icon_32.rgba   : {0} bytes (expected 4096: {1})" -f $rgba32Len, ($rgba32Len -eq 4096))
if ($rgbaLen -ne 262144) { throw ("icon_256.rgba has wrong size: {0}" -f $rgbaLen) }
if ($rgba32Len -ne 4096) { throw ("icon_32.rgba has wrong size: {0}" -f $rgba32Len) }
